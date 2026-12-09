<script lang="ts">
    import { type AgentModel, api } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import ItemList, {
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { from, map, type Observable } from 'rxjs'
    import { link } from 'svelte-spa-router'

    function getAgents(
        options: LoadOptions,
    ): Observable<PaginatedResponse<AgentModel>> {
        return from(api.getAgents()).pipe(
            map(agents => {
                const search = options.search?.toLowerCase() ?? ''
                const items = agents.filter(a =>
                    a.username.toLowerCase().includes(search),
                )
                return { items, offset: 0, total: items.length }
            }),
        )
    }
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>agents</h1>
        <a
            class="btn btn-primary ms-auto"
            href="/manage/agents/create"
            class:disabled={!$adminPermissions.usersCreate}
            use:link
        >
            Add an agent
        </a>
    </div>

    <OnboardingHint>
        Agents are non-human identities. They log in over SSH with their own key
        to the targets of their access roles. They cannot sign in to this
        interface or hold admin roles.
    </OnboardingHint>

    <ItemList load={getAgents} showSearch={true}>
        {#snippet item(agent)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/agents/{agent.id}"
                use:link
            >
                <div class="me-auto">
                    <strong>{agent.username}</strong>
                    {#if agent.disabled}
                        <span class="badge bg-secondary ms-2">Disabled</span>
                    {/if}
                    {#if agent.description}
                        <small class="d-block text-muted"
                            >{agent.description}</small
                        >
                    {/if}
                </div>
                <small class="text-muted me-3">
                    {#if agent.lastUsedAt}
                        used <RelativeDate date={agent.lastUsedAt} />
                    {:else}
                        never used
                    {/if}
                </small>
                <span
                    class="badge"
                    class:bg-success={agent.liveCredentials > 0}
                    class:bg-secondary={agent.liveCredentials === 0}
                >
                    {agent.liveCredentials}
                    live credential{agent.liveCredentials === 1 ? '' : 's'}
                </span>
            </a>
        {/snippet}
    </ItemList>
</div>

<style lang="scss">
    .list-group-item {
        display: flex;
        align-items: center;
    }
</style>
