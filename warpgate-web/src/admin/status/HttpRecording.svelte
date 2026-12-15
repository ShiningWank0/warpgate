<script lang="ts">
    // The requests of an HTTP recording. Everything in a line comes from the
    // client or the target, so it is shown as text only, never as HTML.
    import { Alert, Badge, Button } from '@sveltestrap/sveltestrap'
    import type { Recording } from 'admin/lib/api'
    import DelayedSpinner from 'common/DelayedSpinner.svelte'
    import { stringifyError } from 'common/errors'
    import { onMount } from 'svelte'
    import {
        type HttpRequestLine,
        headersText,
        loadRequests,
    } from './httpRecording'

    interface Props {
        recording: Recording
    }

    let { recording }: Props = $props()

    const PAGE_SIZE = 200

    let requests: HttpRequestLine[] | null = $state(null)
    let error: string | null = $state(null)
    let shown = $state(PAGE_SIZE)

    onMount(async () => {
        try {
            requests = await loadRequests(recording)
        } catch (e) {
            error = await stringifyError(e)
        }
    })

    function isSuccessStatus(status: number) {
        return status >= 200 && status < 400
    }
</script>

{#if error}
    <Alert color="danger">{error}</Alert>
{:else if !requests}
    <DelayedSpinner />
{:else}
    <p class="text-muted">
        <a href="/@warpgate/#/docs/http">What is recorded</a>
    </p>
    {#each requests.slice(0, shown) as request, i (i)}
        <div class="item">
            <div class="d-flex align-items-center gap-2">
                {#if request.response_status}
                    <Badge
                        color={isSuccessStatus(request.response_status)
                            ? 'success'
                            : 'danger'}
                    >
                        {request.response_status}
                    </Badge>
                {:else}
                    <Badge color="secondary">No response</Badge>
                {/if}
                <Badge color={request.method === 'GET' ? 'success' : 'warning'}>
                    {request.method}
                </Badge>
                <code>{request.path}</code>
                {#if request.response_content_type}
                    <code class="text-muted">
                        {request.response_content_type}
                    </code>
                {/if}
                <div class="text-muted ms-auto">
                    {new Date(request.timestamp).toLocaleString()}
                </div>
            </div>

            <details class="contents">
                <summary>Details</summary>
                <div>Headers</div>
                <pre>{headersText(request)}</pre>
                {#if request.request_body}
                    <div>
                        Body
                        <small class="text-muted">
                            {#if request.request_body.truncated}
                                Truncated ({request.request_body.length}
                                bytes in all)
                            {:else}
                                {request.request_body.length}
                                bytes
                            {/if}
                        </small>
                    </div>
                    {#if request.request_body.text != null}
                        <pre>{request.request_body.text}</pre>
                    {:else}
                        <small class="text-muted">base64</small>
                        <pre>{request.request_body.base64}</pre>
                    {/if}
                {/if}
            </details>
        </div>
    {/each}
    {#if shown < requests.length}
        <Button color="link" onclick={() => (shown += PAGE_SIZE)}>
            Show more
        </Button>
    {/if}
{/if}

<style lang="scss">
    .item .contents {
        margin-left: 7rem;
        margin-bottom: 1rem;
    }

    pre {
        white-space: pre-wrap;
        word-break: break-all;
    }
</style>
