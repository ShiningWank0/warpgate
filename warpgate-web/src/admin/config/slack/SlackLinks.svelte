<script lang="ts">
    import { Alert, Button, Input } from '@sveltestrap/sveltestrap'
    import { api, type SlackUserLinkView, type User } from 'admin/lib/api'
    import { stringifyError } from 'common/errors'
    import RelativeDate from 'common/RelativeDate.svelte'
    import PermissionGate from '../../lib/PermissionGate.svelte'
    import { adminPermissions } from '../../lib/store'

    let links: SlackUserLinkView[] = $state([])
    let users: User[] = $state([])
    let slackTeamId = $state('')
    let slackUserId = $state('')
    let userId = $state('')
    let error: string | null = $state(null)

    async function load() {
        if (!$adminPermissions.adminRolesManage) {
            return
        }
        try {
            links = await api.getSlackUserLinks()
            users = (await api.getUsers({})).sort((a, b) =>
                a.username.localeCompare(b.username),
            )
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function add() {
        error = null
        try {
            await api.createSlackUserLink({
                newSlackUserLink: {
                    slackTeamId: slackTeamId.trim(),
                    slackUserId: slackUserId.trim(),
                    userId,
                },
            })
            slackUserId = ''
            userId = ''
            await load()
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function remove(link: SlackUserLinkView) {
        if (!confirm(`Unlink the Slack account of ${link.username}?`)) {
            return
        }
        error = null
        try {
            await api.deleteSlackUserLink({ id: link.id })
            await load()
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    load()
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>slack</h1>
    </div>

    <PermissionGate
        perm="adminRolesManage"
        message="You have no permission to manage Slack links."
    >
        {#if error}
            <Alert color="danger">{error}</Alert>
        {/if}

        <form
            class="d-flex flex-wrap gap-2 mb-4"
            onsubmit={e => {
                e.preventDefault()
                add()
            }}
        >
            <Input
                bind:value={slackTeamId}
                placeholder="Slack workspace ID (T…)"
                aria-label="Slack workspace ID"
                class="w-auto"
            />
            <Input
                bind:value={slackUserId}
                placeholder="Slack user ID (U…)"
                aria-label="Slack user ID"
                class="w-auto"
            />
            <Input
                type="select"
                bind:value={userId}
                aria-label="Warpgate user"
                class="w-auto"
            >
                <option value="">Warpgate user…</option>
                {#each users as user (user.id)}
                    <option value={user.id}>{user.username}</option>
                {/each}
            </Input>
            <Button
                color="primary"
                type="submit"
                disabled={!slackTeamId.trim() || !slackUserId.trim() || !userId}
            >
                Link
            </Button>
        </form>

        {#if links.length}
            <div class="list-group list-group-flush">
                {#each links as link (link.id)}
                    <div class="list-group-item d-flex align-items-center">
                        <div class="me-auto">
                            <strong>{link.username}</strong>
                            <small class="d-block text-muted"
                                >Slack
                                <code>{link.slackTeamId}</code>
                                <code>{link.slackUserId}</code></small
                            >
                        </div>
                        <small class="text-muted me-3"
                            >linked <RelativeDate date={link.created} /></small
                        >
                        <Button
                            color="link"
                            class="text-danger"
                            onclick={() => remove(link)}
                            >Unlink</Button
                        >
                    </div>
                {/each}
            </div>
        {:else}
            <p class="text-muted">No Slack accounts are linked.</p>
        {/if}
    </PermissionGate>
</div>
