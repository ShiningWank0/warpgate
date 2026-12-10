<script lang="ts">
    import { faWarning } from '@fortawesome/free-solid-svg-icons'
    import { Alert, Badge } from '@sveltestrap/sveltestrap'
    import { api, BackgroundTaskState, ListenerState } from 'admin/lib/api'
    import BackgroundTaskStopped from 'admin/lib/BackgroundTaskStopped.svelte'
    import HelpText from 'admin/lib/HelpText.svelte'
    import Loadable from 'common/Loadable.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import Fa from 'svelte-fa'

    const stateBadges: Record<ListenerState, string> = {
        [ListenerState.Listening]: 'success',
        [ListenerState.Disabled]: 'secondary',
        [ListenerState.BindFailed]: 'danger',
    }

    // The chat integrations show theirs on their own settings pages
    const elsewhere = ['slack', 'discord']

    let tasks = $state(loadTasks())

    // Stopped ones come first
    async function loadTasks() {
        return (await api.getBackgroundTasks()).filter(
            t => !elsewhere.includes(t.name),
        )
    }

    function label(name: string): string {
        switch (name) {
            case 'cleanup':
                return __t('Database cleanup')
            case 'log_writer':
                return __t('Log storage')
            case 'node_reaper':
                return __t('Dead node cleanup')
            case 'heartbeat':
                return __t('Cluster heartbeat')
            case 'auth_cleanup':
                return __t('Login state cleanup')
            case 'login_protection':
                return __t('Login protection cleanup')
            case 'session_changes':
                return __t('Session change notices')
            case 'ticket_expiry':
                return __t('Closing expired access')
            case 'approvals':
                return __t('Approvals from other nodes')
            case 'masking_reload':
                return __t('Masked secrets reload')
            case 'config_watch':
                return __t('Config file watch')
            case 'gitops':
                return __t('GitOps sync')
            case 'credential_encryption':
                return __t('Credential encryption')
            default:
                return name
        }
    }
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>network status</h1>
    </div>

    <h5 class="mb-2">Protocol listeners</h5>
    <Loadable promise={api.getListenerStates()}>
        {#snippet children(listeners)}
            <div class="list-group list-group-flush mb-4">
                {#each listeners as listener (listener.name)}
                    <div class="list-group-item">
                        <div class="d-flex align-items-center gap-3">
                            <Badge color={stateBadges[listener.state]}>
                                {listener.state}
                            </Badge>
                            <div class="flex-grow-1">
                                <div class="d-flex align-items-center gap-2">
                                    <strong>{listener.name}</strong>
                                    <code class="ms-auto text-muted">
                                        {listener.address}
                                    </code>
                                </div>
                                {#if listener.error}
                                    <Alert color="danger">
                                        {listener.error}
                                    </Alert>
                                {/if}
                                {#each listener.certificates as cert, index}
                                    <small class="d-block text-muted">
                                        {listener.certificates.length > 1
                                            ? index === 0
                                                ? 'Default certificate'
                                                : 'SNI certificate'
                                            : 'Certificate'}:
                                        {cert.domains.join(', ')}
                                        {#if cert.expiry}
                                            &middot;
                                            <span
                                                class:text-danger={cert.expiry <
                                                    new Date()}
                                            >
                                                expires
                                                <RelativeDate
                                                    date={cert.expiry}
                                                />
                                            </span>
                                        {/if}
                                    </small>
                                {/each}
                            </div>
                        </div>
                    </div>
                {/each}
            </div>
        {/snippet}
    </Loadable>

    <h5 class="mb-2">Background tasks</h5>
    <Loadable promise={tasks}>
        {#snippet children(list)}
            <div class="list-group list-group-flush mb-4">
                {#each list as task (task.name)}
                    <div class="list-group-item">
                        <div
                            class="d-flex align-items-center gap-3"
                            class:mb-2={task.stopped}
                        >
                            {#if task.state === BackgroundTaskState.Stopped}
                                <Badge color="danger">Stopped</Badge>
                            {:else}
                                <Badge color="success">Running</Badge>
                            {/if}
                            <strong>{label(task.name)}</strong>
                        </div>
                        {#if task.notStored}
                            <div
                                class="text-danger small"
                                class:mb-2={task.stopped}
                            >
                                {task.notStored.count}
                                entries not stored since
                                {task.notStored.first.toLocaleString()}
                            </div>
                        {/if}
                        {#if task.stopped}
                            <BackgroundTaskStopped
                                task={task.name}
                                stopped={task.stopped}
                                onstarted={() => (tasks = loadTasks())}
                            />
                        {/if}
                    </div>
                {/each}
            </div>
        {/snippet}
    </Loadable>

    <h5 class="mb-2">Client IP detection</h5>
    <p>Shows exactly how this client's IPs is being detected by Warpgate.</p>
    <HelpText>
        Your setup must ensure that Warpgate can see the actual client's IP
        address instead of the IP of a reverse proxy or a load balancer. This
        ensures that both audit and login protection will work correctly.
    </HelpText>
    <Loadable promise={api.getIpEcho()}>
        {#snippet children(ipEcho)}
            <div class="list-group list-group-flush mb-3">
                <div class="list-group-item d-flex">
                    <span>Peer IP as seen by the server</span>
                    <span class="ms-auto">
                        {#if !ipEcho.peerIp}
                            <span
                                class="d-flex gap-2 align-items-center text-warning"
                            >
                                <Fa icon={faWarning} />
                                unknown
                            </span>
                        {:else}
                            <code>
                                {ipEcho.peerIp}
                            </code>
                        {/if}
                    </span>
                </div>
                <div class="list-group-item d-flex">
                    <span>X-Forwarded-For header value</span>
                    {#if !ipEcho.xForwardedFor}
                        <span class="ms-auto text-muted">not present</span>
                    {:else}
                        <code class="ms-auto">
                            {ipEcho.xForwardedFor}
                        </code>
                    {/if}
                </div>
                <div class="list-group-item d-flex">
                    <span>Trust X-Forwarded-* headers</span>
                    <span class="ms-auto">
                        {#if !ipEcho.trustXForwardedHeaders &&
                            ipEcho.xForwardedFor}
                            <span
                                class="d-flex gap-2 align-items-center text-warning"
                            >
                                <Fa icon={faWarning} />
                                disabled
                            </span>
                        {:else}
                            {ipEcho.trustXForwardedHeaders
                                ? 'enabled'
                                : 'disabled'}
                        {/if}
                    </span>
                </div>
                <div class="list-group-item d-flex">
                    <span>Detected client IP</span>
                    <span class="ms-auto">
                        {#if !ipEcho.clientIp}
                            <span
                                class="d-flex gap-2 align-items-center text-warning"
                            >
                                <Fa icon={faWarning} />
                                unknown
                            </span>
                        {:else}
                            <code>{ipEcho.clientIp}</code>
                        {/if}
                    </span>
                </div>
            </div>
        {/snippet}
    </Loadable>
</div>
