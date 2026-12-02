<script lang="ts">
    import { Alert, Button, Input } from '@sveltestrap/sveltestrap'
    import { api, type DiscordUserLinkView, type User } from 'admin/lib/api'
    import { stringifyError } from 'common/errors'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import PermissionGate from '../../lib/PermissionGate.svelte'
    import { adminPermissions } from '../../lib/store'

    let links: DiscordUserLinkView[] = $state([])
    let users: User[] = $state([])
    let discordUserId = $state('')
    let userId = $state('')
    let error: string | null = $state(null)

    async function load() {
        if (!$adminPermissions.adminRolesManage) {
            return
        }
        try {
            links = await api.getDiscordUserLinks()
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
            await api.createDiscordUserLink({
                newDiscordUserLink: {
                    discordUserId: discordUserId.trim(),
                    userId,
                },
            })
            discordUserId = ''
            userId = ''
            await load()
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function remove(link: DiscordUserLinkView) {
        error = null
        try {
            await api.deleteDiscordUserLink({ id: link.id })
            await load()
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    load()
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>discord</h1>
    </div>

    <OnboardingHint>
        Link a person's Discord account to their Warpgate user. Only linked
        accounts can approve or deny requests from Discord, with the linked
        user's permissions, and only for the targets the configuration file
        allows. People cannot link themselves. The Discord integration itself is
        configured in the configuration file (<code>discord:</code>).
    </OnboardingHint>

    <PermissionGate
        perm="adminRolesManage"
        message="You have no permission to manage Discord links."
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
                bind:value={discordUserId}
                placeholder="Discord user ID (numeric)"
                aria-label="Discord user ID"
                inputmode="numeric"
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
                disabled={!discordUserId.trim() || !userId}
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
                                >Discord
                                <code>{link.discordUserId}</code></small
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
            <p class="text-muted">No Discord accounts are linked.</p>
        {/if}
    </PermissionGate>
</div>
