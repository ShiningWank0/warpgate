"""Registered commands: a role without "any command" lets its users run only
the registered commands assigned to it, and Warpgate sends the target the
exact command line it built from the checked request."""

import json
import subprocess
import time
from uuid import uuid4

import pytest
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
from .test_api import (
    _create_admin_role,
    _create_user_api_token,
    _create_user_with_role,
    make_limited_admin_role_payload,
)
from .test_ssh_proto import common_args
from .util import wait_port


def logged(wg: WarpgateProcess, username: str, event: str):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        return [
            entry.values
            for entry in api.get_logs(sdk.GetLogsRequest(username=username, limit=200))
            if (entry.values or {}).get("_type") == event
        ]


def wait_for(fetch, done, timeout=15):
    deadline = time.monotonic() + timeout
    while True:
        value = fetch()
        if done(value) or time.monotonic() > deadline:
            return value
        time.sleep(0.5)


def command(api, name, program, args="", params=""):
    return api.create_registered_command(
        sdk.RegisteredCommandData(
            name=name, description="", program=program, args=args, params=params
        )
    )


def ssh_target(api, port=22):
    return api.create_target(
        sdk.TargetDataRequest(
            name=f"ssh-{uuid4()}",
            require_approval=False,
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            options=sdk.TargetOptions(
                sdk.TargetOptionsTargetSSHOptions(
                    kind="Ssh",
                    allow_insecure_algos=False,
                    host="localhost",
                    port=port,
                    username="root",
                    auth=sdk.SSHTargetAuth(
                        sdk.SSHTargetAuthSshTargetPublicKeyAuth(kind="PublicKey")
                    ),
                )
            ),
        )
    )


def http_target(api):
    return api.create_target(
        sdk.TargetDataRequest(
            name=f"http-{uuid4()}",
            require_approval=False,
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            options=sdk.TargetOptions(
                sdk.TargetOptionsTargetHTTPOptions(
                    kind="Http",
                    headers={},
                    url="http://localhost:9",
                    tls=sdk.Tls(mode=sdk.TlsMode.DISABLED, verify=False),
                )
            ),
        )
    )


def limit_targets(api, cmd, all_targets, targets):
    """Saves the command's definition as it is, with this target limit"""
    return api.update_registered_command(
        cmd.id,
        sdk.RegisteredCommandData(
            name=cmd.name,
            description=cmd.description,
            program=cmd.program,
            args=cmd.args,
            params=cmd.params,
            all_targets=all_targets,
            target_ids=[t.id for t in targets],
        ),
    )


def set_commands(api, role, any_command, commands):
    api.update_role_commands(
        role.id,
        sdk.RoleCommandsView(
            any_command=any_command,
            secrets_unmasked=False,
            command_ids=[c.id for c in commands],
        ),
    )


class Test:
    def test_registered_commands(
        self,
        processes: ProcessManager,
        timeout,
        wg_c_ed25519_pubkey,
        shared_wg: WarpgateProcess,
    ):
        ssh_port = processes.start_ssh_server(
            trusted_keys=[wg_c_ed25519_pubkey.read_text()]
        )
        wait_port(ssh_port)
        suffix = uuid4().hex[:8]
        echo_name, touch_name = f"echo-{suffix}", f"touch-{suffix}"

        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            echo = command(
                api, echo_name, "/bin/echo", "{word}", "word = enum alpha,beta"
            )
            touch = command(api, touch_name, "/bin/touch", "/tmp/changed")
            role = api.create_role(
                sdk.RoleDataRequest(name=f"role-{uuid4()}"), any_command=False
            )
            # A new role allows nothing until commands are assigned
            assert api.get_role_commands(role.id).any_command is False
            set_commands(api, role, False, [echo])
            user = api.create_user(sdk.CreateUserRequest(username=f"user-{uuid4()}"))
            api.create_password_credential(
                user.id, sdk.NewPasswordCredential(password="123")
            )
            api.add_user_role(user.id, role.id)
            target = ssh_target(api, ssh_port)
            api.add_target_role(target.id, role.id)
            # The role is on it too: only the command's limit keeps it out
            elsewhere = ssh_target(api, ssh_port)
            api.add_target_role(elsewhere.id, role.id)

        def run(request, stdin=None):
            args = ["-T", *common_args]
            if request is not None:
                args.append(request)
            client = processes.start_ssh_client(
                f"{user.username}:{target.name}@localhost",
                "-p",
                str(shared_wg.ssh_port),
                *args,
                password="123",
                stderr=subprocess.PIPE,
            )
            stdout, stderr = client.communicate(input=stdin, timeout=timeout)
            return client.returncode, stdout, stderr

        assert run(f"{echo_name} word=alpha")[:2] == (0, b"alpha\n")

        # Each refusal: the request, the reason in the audit record and the
        # code the client is told on stderr
        refusals = [
            (f"{echo_name} word=gamma", "invalid_value", "invalid_value"),
            (f"{echo_name} word=alpha;id", "invalid_value", "invalid_value"),
            (f"{echo_name} word=$(id)", "invalid_value", "invalid_value"),
            (f"{echo_name} word=alpha && id", "malformed", "malformed_request"),
            (f"{echo_name} word=alpha word=beta", "duplicate_argument", "duplicate_argument"),
            (f"{echo_name}", "missing_argument", "missing_argument"),
            (f"{echo_name} other=alpha", "unknown_argument", "unknown_argument"),
            ("id", "unknown_command", "command_not_available"),
            ("sh -c id", "malformed", "malformed_request"),
            # A registered command the role does not assign reads like one
            # that does not exist, also when its arguments are wrong
            (touch_name, "not_permitted", "command_not_available"),
            (f"{touch_name} x=1", "not_permitted", "command_not_available"),
        ]
        notice_of_code = {}
        for request, _, code in refusals:
            exit_code, out, err = run(request)
            assert exit_code == 255 and out == b"", (request, err)
            notices = [
                line
                for line in err.decode("ascii").splitlines()
                if line.startswith("warpgate: refused: ")
            ]
            assert len(notices) == 1, (request, err)
            assert notices[0].startswith(f"warpgate: refused: {code}: "), (request, err)
            # A fixed line per code: nothing of the request is in it
            assert notice_of_code.setdefault(code, notices[0]) == notices[0]

        # No shell without "any command"
        exit_code, out, err = run(None, stdin=b"echo shell-ran\n")
        assert exit_code == 255 and b"shell-ran" not in out
        assert b"warpgate: refused: registered_commands_only: " in err, err

        container = processes.ssh_containers[ssh_port]
        exists = subprocess.run(["docker", "exec", container, "test", "-e", "/tmp/changed"])
        assert exists.returncode != 0

        # Every refusal leaves one denial record with its finer reason
        denied = wait_for(
            lambda: [
                entry
                for entry in logged(shared_wg, user.username, "SshCommandDenied1")
                if entry.get("kind") == "exec"
            ],
            lambda entries: len(entries) >= len(refusals),
        )
        assert sorted(entry.get("reason") for entry in denied) == sorted(
            reason for _, reason, _ in refusals
        ), denied
        requested = logged(shared_wg, user.username, "SshCommandRequested1")
        assert [entry.get("command_line") for entry in requested] == [
            "'/bin/echo' 'alpha'"
        ], requested
        finished = wait_for(
            lambda: logged(shared_wg, user.username, "SshCommandFinished1"),
            lambda entries: len(entries) >= 1,
        )
        assert [
            (entry.get("command"), entry.get("ended"), str(entry.get("exit_code")))
            for entry in finished
        ] == [(echo_name, "exit_status", "0")], finished

        # A command limited to other targets, or to none, reads like one the
        # role does not assign; listed for this target, it runs again
        for limit in ([elsewhere], []):
            with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
                limit_targets(api, echo, False, limit)
            exit_code, out, err = run(f"{echo_name} word=alpha")
            assert exit_code == 255 and out == b"", (limit, err)
            assert b"warpgate: refused: command_not_available: " in err, err
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            limit_targets(api, echo, False, [elsewhere, target])
        assert run(f"{echo_name} word=beta")[:2] == (0, b"beta\n")

        # With "any command" the request goes to the target as written, and
        # a command's target limit does not apply
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            limit_targets(api, echo, False, [])
            set_commands(api, role, True, [])
        assert run("echo any-command")[:2] == (0, b"any-command\n")

    def test_command_roles(self, shared_wg: WarpgateProcess):
        suffix = uuid4().hex[:8]
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            created = command(api, f"uptime-{suffix}", "/usr/bin/uptime")
            assert created.roles == []
            assert api.get_registered_command(created.id).roles == []

            # Listed by name, whatever the order of assignment
            second = api.create_role(sdk.RoleDataRequest(name=f"b-{suffix}"))
            first = api.create_role(sdk.RoleDataRequest(name=f"a-{suffix}"))
            set_commands(api, second, False, [created])
            set_commands(api, first, True, [created])
            other = api.create_role(sdk.RoleDataRequest(name=f"c-{suffix}"))
            set_commands(api, other, True, [])

            expected = [(first.id, first.name), (second.id, second.name)]
            fetched = api.get_registered_command(created.id)
            assert fetched.name == created.name
            assert [(r.id, r.name) for r in fetched.roles] == expected
            listed = next(
                c for c in api.get_registered_commands() if c.id == created.id
            )
            assert [(r.id, r.name) for r in listed.roles] == expected
            updated = api.update_registered_command(
                created.id,
                sdk.RegisteredCommandData(
                    name=created.name, description="changed", program="/usr/bin/uptime"
                ),
            )
            assert [(r.id, r.name) for r in updated.roles] == expected

            set_commands(api, second, False, [])
            assert [r.id for r in api.get_registered_command(created.id).roles] == [
                first.id
            ]

            with pytest.raises(sdk.ApiException) as error:
                api.get_registered_command(str(uuid4()))
            assert error.value.status == 404

    def test_command_targets(self, shared_wg: WarpgateProcess):
        suffix = uuid4().hex[:8]
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            # Left out on creation: all targets
            created = command(api, f"uptime-{suffix}", "/usr/bin/uptime")
            assert created.all_targets is True and created.targets == []
            a = ssh_target(api)
            b = ssh_target(api)
            first, second = sorted([a, b], key=lambda t: t.name)

            saved = limit_targets(api, created, False, [second, first])
            expected = [(first.id, first.name), (second.id, second.name)]
            assert saved.all_targets is False
            assert [(t.id, t.name) for t in saved.targets] == expected
            fetched = api.get_registered_command(created.id)
            assert [(t.id, t.name) for t in fetched.targets] == expected
            listed = next(
                c for c in api.get_registered_commands() if c.id == created.id
            )
            assert listed.all_targets is False
            assert [(t.id, t.name) for t in listed.targets] == expected

            # An update that leaves both out keeps the limit
            updated = api.update_registered_command(
                created.id,
                sdk.RegisteredCommandData(
                    name=created.name, description="changed", program="/usr/bin/uptime"
                ),
            )
            assert updated.description == "changed"
            assert updated.all_targets is False
            assert [(t.id, t.name) for t in updated.targets] == expected

            # A target that does not exist, or too many: refused, nothing saved
            for ids in ([first.id, str(uuid4())], [str(uuid4()) for _ in range(1001)]):
                with pytest.raises(sdk.ApiException) as error:
                    api.update_registered_command(
                        created.id,
                        sdk.RegisteredCommandData(
                            name=created.name,
                            program="/usr/bin/uptime",
                            all_targets=False,
                            target_ids=ids,
                        ),
                    )
                assert error.value.status == 400
            assert [
                (t.id, t.name) for t in api.get_registered_command(created.id).targets
            ] == expected

            # Deleting a target takes it off the list; it does not widen
            api.delete_target(first.id)
            fetched = api.get_registered_command(created.id)
            assert fetched.all_targets is False
            assert [t.id for t in fetched.targets] == [second.id]
            api.delete_target(second.id)
            fetched = api.get_registered_command(created.id)
            assert fetched.all_targets is False and fetched.targets == []

            # Targets sent with all targets are refused, not dropped: given
            # with all_targets, or left to an all-targets default
            c = ssh_target(api)
            saved = limit_targets(api, created, True, [])
            assert saved.all_targets is True and saved.targets == []
            for data in (
                sdk.RegisteredCommandData(
                    name=created.name,
                    program="/usr/bin/uptime",
                    all_targets=True,
                    target_ids=[c.id],
                ),
                sdk.RegisteredCommandData(
                    name=created.name, program="/usr/bin/uptime", target_ids=[c.id]
                ),
            ):
                with pytest.raises(sdk.ApiException) as error:
                    api.update_registered_command(created.id, data)
                assert error.value.status == 400
            with pytest.raises(sdk.ApiException) as error:
                api.create_registered_command(
                    sdk.RegisteredCommandData(
                        name=f"w-{suffix}", program="/usr/bin/w", target_ids=[c.id]
                    )
                )
            assert error.value.status == 400
            fetched = api.get_registered_command(created.id)
            assert fetched.all_targets is True and fetched.targets == []
            saved = api.update_registered_command(
                created.id,
                sdk.RegisteredCommandData(
                    name=created.name, program="/usr/bin/uptime", all_targets=False
                ),
            )
            assert saved.all_targets is False and saved.targets == []

            # A limit given on creation is kept
            limited = api.create_registered_command(
                sdk.RegisteredCommandData(
                    name=f"df-{suffix}",
                    program="/usr/bin/df",
                    all_targets=False,
                    target_ids=[c.id],
                )
            )
            assert limited.all_targets is False
            assert [t.id for t in limited.targets] == [c.id]

    def test_command_targets_are_ssh_targets(self, shared_wg: WarpgateProcess):
        suffix = uuid4().hex[:8]
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            ssh = ssh_target(api)
            web = http_target(api)
            created = command(api, f"uptime-{suffix}", "/usr/bin/uptime")
            saved = limit_targets(api, created, False, [ssh])
            assert [t.id for t in saved.targets] == [ssh.id]

            # A target of another kind is refused and nothing changes
            with pytest.raises(sdk.ApiException) as error:
                limit_targets(api, created, False, [ssh, web])
            assert error.value.status == 400
            assert "not an SSH target" in error.value.body
            fetched = api.get_registered_command(created.id)
            assert fetched.all_targets is False
            assert [t.id for t in fetched.targets] == [ssh.id]

            name = f"df-{suffix}"
            with pytest.raises(sdk.ApiException) as error:
                api.create_registered_command(
                    sdk.RegisteredCommandData(
                        name=name,
                        program="/usr/bin/df",
                        all_targets=False,
                        target_ids=[web.id],
                    )
                )
            assert error.value.status == 400
            assert name not in [c.name for c in api.get_registered_commands()]

    def test_role_command_limit(self, shared_wg: WarpgateProcess):
        suffix = uuid4().hex[:8]
        with admin_client(f"https://localhost:{shared_wg.http_port}") as api:
            names = [f"c{i:04d}-{suffix}" for i in range(1001)]
            text = command_file(
                *({"name": name, "program": "/usr/bin/true"} for name in names)
            )
            preview = api.preview_registered_command_import(
                sdk.CommandImportRequest(file=text)
            )
            assert import_file(api, text, preview.digest).created == 1001
            ids = {c.name: c.id for c in api.get_registered_commands()}
            commands = [ids[name] for name in names]
            role = api.create_role(
                sdk.RoleDataRequest(name=f"role-{suffix}"), any_command=False
            )
            first = commands[0]
            api.update_role_commands(
                role.id,
                sdk.RoleCommandsView(
                    any_command=False, secrets_unmasked=False, command_ids=[first]
                ),
            )

            # More than 1000: refused, and nothing changes
            with pytest.raises(sdk.ApiException) as error:
                api.update_role_commands(
                    role.id,
                    sdk.RoleCommandsView(
                        any_command=True,
                        secrets_unmasked=False,
                        command_ids=commands,
                    ),
                )
            assert error.value.status == 400
            assert "at most 1000 commands" in error.value.body
            kept = api.get_role_commands(role.id)
            assert kept.any_command is False and kept.command_ids == [first]

            # 1000 distinct commands pass, also when one is sent twice
            saved = api.update_role_commands(
                role.id,
                sdk.RoleCommandsView(
                    any_command=False,
                    secrets_unmasked=False,
                    command_ids=commands[:1000] + [first],
                ),
            )
            assert sorted(saved.command_ids) == sorted(commands[:1000])

    def test_command_import(self, shared_wg: WarpgateProcess):
        url = f"https://localhost:{shared_wg.http_port}"
        suffix = uuid4().hex[:8]
        with admin_client(url) as api:
            kept = command(api, f"kept-{suffix}", "/usr/bin/uptime")
            changed = command(api, f"status-{suffix}", "/usr/bin/systemctl")
            target = ssh_target(api)
            changed = limit_targets(api, changed, False, [target])
            role = api.create_role(
                sdk.RoleDataRequest(name=f"role-{suffix}"), any_command=False
            )
            set_commands(api, role, False, [changed])

            # An export imported as it is changes nothing
            exported = export_text(url)
            assert exported == export_text(url)
            data = json.loads(exported)
            assert data["version"] == 1
            assert [c["name"] for c in data["commands"]] == sorted(
                c["name"] for c in data["commands"]
            )
            entry = next(c for c in data["commands"] if c["name"] == changed.name)
            assert set(entry) == {"name", "description", "program", "args", "params"}
            preview = api.preview_registered_command_import(
                sdk.CommandImportRequest(file=exported)
            )
            assert preview.added == [] and preview.changed == []
            assert preview.refused == []
            assert len(preview.unchanged) == len(data["commands"])
            result = import_file(api, exported, preview.digest)
            assert (result.created, result.updated) == (0, 0)

            # A new command and a change; a command the file leaves out stays
            text = command_file(
                {
                    "name": changed.name,
                    "description": "changed",
                    "program": "/usr/bin/systemctl",
                    "args": "status {unit}",
                    "params": "unit = unit",
                },
                {"name": f"df-{suffix}", "program": "/usr/bin/df"},
            )
            preview = api.preview_registered_command_import(
                sdk.CommandImportRequest(file=text)
            )
            assert [c.name for c in preview.added] == [f"df-{suffix}"]
            assert [(c.current.args, c.wanted.args) for c in preview.changed] == [
                ("", "status {unit}")
            ]
            result = import_file(api, text, preview.digest)
            assert (result.created, result.updated) == (1, 1)

            updated = api.get_registered_command(changed.id)
            assert (updated.description, updated.args) == ("changed", "status {unit}")
            # Its roles and target limit are as they were
            assert [r.id for r in updated.roles] == [role.id]
            assert updated.all_targets is False
            assert [t.id for t in updated.targets] == [target.id]
            assert api.get_role_commands(role.id).command_ids == [changed.id]
            added = next(
                c for c in api.get_registered_commands() if c.name == f"df-{suffix}"
            )
            assert added.all_targets is True and added.roles == []
            assert api.get_registered_command(kept.id).program == "/usr/bin/uptime"
            # Recorded with the limit the command keeps
            def imported(found):
                return [e for e in found if e.get("args") == "status {unit}"]

            events = wait_for(
                lambda: imported(command_events(shared_wg, changed.name)), bool
            )
            assert [e.get("action") for e in events] == ["updated"]
            event = events[0]
            assert event["all_targets"] == "false"
            assert event["target_ids"] == str(target.id)

            # One refused definition: nothing is written
            before = export_text(url)
            text = command_file(
                {"name": f"new-{suffix}", "program": "/usr/bin/w"},
                {"name": kept.name, "program": "/usr/bin/w"},
                {"name": f"bad-{suffix}", "program": "relative"},
            )
            preview = api.preview_registered_command_import(
                sdk.CommandImportRequest(file=text)
            )
            assert [r.name for r in preview.refused] == [f"bad-{suffix}"]
            with pytest.raises(sdk.ApiException) as error:
                import_file(api, text, preview.digest)
            assert error.value.status == 400
            assert export_text(url) == before

            # Refused as a whole
            too_many = command_file(
                *({"name": f"c{i}-{suffix}", "program": "/bin/true"} for i in range(2001))
            )
            for text in (
                "not json",
                json.dumps({"version": 2, "commands": []}),
                json.dumps({"version": 1, "commands": [], "roles": []}),
                command_file(
                    {"name": kept.name, "program": "/usr/bin/w", "target_ids": []}
                ),
                too_many,
            ):
                with pytest.raises(sdk.ApiException) as error:
                    api.preview_registered_command_import(
                        sdk.CommandImportRequest(file=text)
                    )
                assert error.value.status == 400, text[:80]
                with pytest.raises(sdk.ApiException) as error:
                    import_file(api, text, "0" * 32)
                assert error.value.status == 400, text[:80]
            duplicate = command_file(
                {"name": f"twice-{suffix}", "program": "/usr/bin/w"},
                {"name": f"twice-{suffix}", "program": "/usr/bin/id"},
            )
            preview = api.preview_registered_command_import(
                sdk.CommandImportRequest(file=duplicate)
            )
            assert [r.name for r in preview.refused] == [f"twice-{suffix}"]
            large = command_file() + " " * (1024 * 1024)
            with pytest.raises(sdk.ApiException) as error:
                api.preview_registered_command_import(
                    sdk.CommandImportRequest(file=large)
                )
            assert error.value.status == 400
            assert export_text(url) == before

            # A change after the preview: the import is refused
            text = command_file({"name": kept.name, "program": "/usr/bin/w"})
            preview = api.preview_registered_command_import(
                sdk.CommandImportRequest(file=text)
            )
            api.update_registered_command(
                kept.id,
                sdk.RegisteredCommandData(
                    name=kept.name, description="other", program="/usr/bin/uptime"
                ),
            )
            with pytest.raises(sdk.ApiException) as error:
                import_file(api, text, preview.digest)
            assert error.value.status == 409
            assert api.get_registered_command(kept.id).program == "/usr/bin/uptime"

            # Without the permission to edit roles: neither preview nor import
            viewer = limited_admin_api(api, url)
            empty = command_file()
            with viewer as limited:
                assert limited.export_registered_commands().version == 1
                with pytest.raises(sdk.ApiException) as error:
                    limited.preview_registered_command_import(
                        sdk.CommandImportRequest(file=empty)
                    )
                assert error.value.status == 403
                digest = api.preview_registered_command_import(
                    sdk.CommandImportRequest(file=empty)
                ).digest
                with pytest.raises(sdk.ApiException) as error:
                    import_file(limited, empty, digest)
                assert error.value.status == 403


def command_file(*commands):
    return json.dumps({"version": 1, "commands": list(commands)}, indent=2)


def export_text(url):
    response = requests.get(
        f"{url}/@warpgate/admin/api/commands/export",
        headers={"X-Warpgate-Token": "token-value"},
        verify=False,
    )
    response.raise_for_status()
    return response.text


def import_file(api, text, digest):
    return api.import_registered_commands(
        sdk.CommandImportApplyRequest(file=text, digest=digest)
    )


def command_events(wg: WarpgateProcess, name):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        return [
            entry.values
            for entry in api.get_logs(sdk.GetLogsRequest(limit=200))
            if (entry.values or {}).get("_type") == "RegisteredCommandChanged1"
            and (entry.values or {}).get("name") == name
        ]


def limited_admin_api(api, url):
    """A client for an administrator who may do everything but edit roles"""
    permissions = {
        key: True
        for key, value in make_limited_admin_role_payload().items()
        if value is False and key != "access_roles_edit"
    }
    role = _create_admin_role(api, make_limited_admin_role_payload(**permissions))
    user = _create_user_with_role(api, role.id)
    return admin_client(url, _create_user_api_token(url, user.username, "123"))
