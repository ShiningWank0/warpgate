<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import { api, type BackgroundTaskStop } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'

    interface Props {
        /** `cleanup`, `discord` or `slack` */
        task: string
        stopped: BackgroundTaskStop
        onstarted: () => void
    }

    let { task, stopped, onstarted }: Props = $props()

    let error: string | null = $state(null)

    async function start() {
        error = null
        try {
            await api.startBackgroundTask({ name: task })
            onstarted()
        } catch (e) {
            error = await stringifyError(e)
        }
    }
</script>

<Alert color="danger">
    <div>
        Stopped by an unexpected error at {stopped.at.toLocaleString()}.
    </div>
    {#if stopped.location}
        <div><code>{stopped.location}</code></div>
    {/if}
    <div class="text-break"><code>{stopped.message}</code></div>
    <div class="mb-2">Look at the log for the cause, then start it again.</div>
    <AsyncButton color="danger" size="sm" click={start}>
        Start again
    </AsyncButton>
    {#if error}
        <div class="mt-2">{error}</div>
    {/if}
</Alert>
