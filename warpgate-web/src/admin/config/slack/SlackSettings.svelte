<script lang="ts">
    import PermissionGate from '../../lib/PermissionGate.svelte'
    import ChatSettings, {
        type Field,
        type Token,
    } from '../chat/ChatSettings.svelte'

    const fields: Field[] = [
        { key: 'enabled', label: 'Enabled', kind: 'bool' },
        { key: 'language', label: 'Language', kind: 'language' },
        { key: 'team_id', label: 'Workspace ID', kind: 'text' },
        {
            key: 'channels.approvals',
            label: 'Approvals channel ID',
            kind: 'text',
        },
        {
            key: 'chat_approval.targets',
            label: 'Targets decided in Slack',
            kind: 'list',
        },
        {
            key: 'chat_approval.max_duration',
            label: 'Longest duration decided in Slack',
            kind: 'text',
        },
        { key: 'proxy', label: 'Proxy', kind: 'text' },
        { key: 'admin_url', label: 'Admin interface URL', kind: 'text' },
    ]

    const tokens: Token[] = [
        { key: 'bot_token', label: 'Bot token' },
        { key: 'app_token', label: 'App-level token' },
    ]
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>slack settings</h1>
    </div>

    <PermissionGate
        perm="configEdit"
        message="You have no permission to change Slack settings."
    >
        <ChatSettings integration="slack" {fields} {tokens} />
    </PermissionGate>
</div>
