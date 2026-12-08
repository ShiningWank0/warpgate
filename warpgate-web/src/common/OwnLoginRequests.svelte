<script lang="ts">
    import { faArrowRight } from '@fortawesome/free-solid-svg-icons'
    import EmptyState from 'common/EmptyState.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { type AuthStateResponseInternal, api } from 'gateway/lib/api'
    import Fa from 'svelte-fa'

    // The signed-in user's own logins waiting for their approval in the
    // browser. Each opens the approval page, whose address SSH clients print.
    interface Props {
        // Show nothing at all while none is waiting
        hideWhenEmpty?: boolean
    }

    let { hideWhenEmpty = false }: Props = $props()

    let requests: AuthStateResponseInternal[] = $state([])
    let loaded = $state(false)

    async function reload() {
        try {
            requests = await api.getWebAuthRequests()
        } catch {
            // Keeps the last list: a failed refresh is not an empty list
        }
        loaded = true
    }

    $effect(() => {
        void reload()
        const socket = new WebSocket(
            `wss://${location.host}/@warpgate/api/auth/web-auth-requests/stream`,
        )
        socket.addEventListener('message', () => {
            void reload()
        })
        return () => socket.close()
    })
</script>

{#if loaded && (requests.length || !hideWhenEmpty)}
    <div class="mb-4">
        <h4>Your logins awaiting approval</h4>
        {#if requests.length}
            <div class="list-group list-group-flush">
                {#each requests as request (request.id)}
                    <a
                        class="list-group-item list-group-item-action d-flex align-items-center"
                        href="/@warpgate#/login/{request.id}"
                    >
                        <div>
                            <strong class="d-block">
                                {request.protocol}
                                authentication request
                            </strong>
                            <small class="text-muted">
                                <RelativeDate date={request.started} />
                                {#if request.address}
                                    <span class="ms-2">
                                        From {request.address}
                                    </span>
                                {/if}
                            </small>
                        </div>
                        <Fa class="ms-auto" icon={faArrowRight} />
                    </a>
                {/each}
            </div>
        {:else}
            <EmptyState title="Nothing is waiting" />
        {/if}
    </div>
{/if}
