"""Registered commands: a role without "any command" lets its users run only
the registered commands assigned to it, and Warpgate sends the target the
exact command line it built from the checked request."""

import subprocess
import time
from uuid import uuid4

import pytest

from .api_client import admin_client, sdk
from .conftest import ProcessManager, WarpgateProcess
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
