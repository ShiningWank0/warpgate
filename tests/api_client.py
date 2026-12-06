from contextlib import contextmanager

try:
    # in-IDE
    import api_sdk.openapi_client as sdk
except ImportError:
    import openapi_client as sdk


class AdminApi(sdk.DefaultApi):
    def create_role(self, *args, any_command=True, **kwargs):
        """New roles start with no commands. Most tests use a role for a
        shell or any command, as before roles carried commands, so this
        allows any command unless `any_command=False`"""
        role = super().create_role(*args, **kwargs)
        if not any_command:
            return role
        self.update_role_commands(
            role.id,
            sdk.RoleCommandsView(
                any_command=True, secrets_unmasked=False, command_ids=[]
            ),
        )
        return self.get_role(role.id)


@contextmanager
def admin_client(host, token="token-value"):
    config = sdk.Configuration(
        host=f"{host}/@warpgate/admin/api",
        api_key={
            "TokenSecurityScheme": token,
        },
    )
    config.verify_ssl = False
    with sdk.ApiClient(config) as api_client:
        yield AdminApi(api_client)
