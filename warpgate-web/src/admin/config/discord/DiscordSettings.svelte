<script lang="ts">
    import PermissionGate from '../../lib/PermissionGate.svelte'
    import ChatSettings, {
        type Field,
        type Token,
    } from '../chat/ChatSettings.svelte'

    const fields: Field[] = [
        { key: 'enabled', label: 'Enabled', kind: 'bool' },
        { key: 'language', label: 'Language', kind: 'language' },
        {
            key: 'channels.approvals',
            label: 'Approvals channel ID',
            kind: 'text',
        },
        {
            key: 'posts.alerts',
            label: 'Post alerts',
            kind: 'post',
            channel: 'channels.alerts',
        },
        { key: 'channels.alerts', label: 'Alerts channel ID', kind: 'text' },
        {
            key: 'posts.periodic_checks',
            label: 'Post periodic checks',
            kind: 'post',
            channel: 'channels.periodic_checks',
        },
        {
            key: 'channels.periodic_checks',
            label: 'Periodic checks channel ID',
            kind: 'text',
        },
        {
            key: 'posts.vulnerabilities',
            label: 'Post vulnerabilities',
            kind: 'post',
            channel: 'channels.vulnerabilities',
        },
        {
            key: 'channels.vulnerabilities',
            label: 'Vulnerabilities channel ID',
            kind: 'text',
        },
        {
            key: 'posts.work_logs',
            label: 'Post work logs',
            kind: 'post',
            channel: 'channels.work_logs',
        },
        {
            key: 'channels.work_logs',
            label: 'Work logs channel ID',
            kind: 'text',
        },
        {
            key: 'posts.login_approvals',
            label: 'Post login approvals',
            kind: 'bool',
        },
        {
            key: 'channels.login_approvals',
            label: 'Login approvals channel ID',
            kind: 'text',
        },
        { key: 'alert_events', label: 'Alert events', kind: 'list' },
        {
            key: 'record_thread_comments',
            label: 'Record thread comments',
            kind: 'bool',
        },
        { key: 'proxy', label: 'Proxy', kind: 'text' },
        { key: 'admin_url', label: 'Admin interface URL', kind: 'text' },
    ]

    const tokens: Token[] = [{ key: 'bot_token', label: 'Bot token' }]
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>discord settings</h1>
    </div>

    <PermissionGate
        perm="configEdit"
        message="You have no permission to change Discord settings."
    >
        <ChatSettings integration="discord" {fields} {tokens} />
    </PermissionGate>
</div>
