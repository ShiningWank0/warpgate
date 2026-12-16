<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import AdminName from 'admin/lib/AdminName.svelte'
    import {
        api,
        type RegisteredCommandData,
        type RegisteredCommandView,
        type Role,
    } from 'admin/lib/api'
    import { adminRegion } from 'admin/lib/appearanceMarks'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import Loadable from 'common/Loadable.svelte'
    import StickyActionBar from 'common/StickyActionBar.svelte'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    import { link, replace } from 'svelte-spa-router'
    import { adminPermissions } from '../lib/store'
    import CommandFields from './CommandFields.svelte'
    import { describeParams } from './commandParams'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()

    let command: RegisteredCommandView | undefined = $state()
    let draft: RegisteredCommandData = $state(dataOf())
    let roles: Role[] = $state([])
    // Shown right above the action bar, next to the buttons that set it
    let saved = $state(false)
    let error: string | null = $state(null)

    setCurrentSidebarSubtitle(() => command?.name)
    const initPromise = init()

    const commandLine = $derived(
        [draft.program, draft.args ?? ''].filter(part => part.trim()).join(' '),
    )
    const paramRules = $derived(describeParams(draft.params ?? ''))
    const commandRoles = $derived(
        (command?.roles ?? []).map(assigned => ({
            ...assigned,
            description: roles.find(r => r.id === assigned.id)?.description,
        })),
    )

    function dataOf(view?: RegisteredCommandView): RegisteredCommandData {
        return {
            name: view?.name ?? '',
            description: view?.description ?? '',
            program: view?.program ?? '',
            args: view?.args ?? '',
            params: view?.params ?? '',
        }
    }

    async function init() {
        ;[command, roles] = await Promise.all([
            api.getRegisteredCommand({ id: params.id }),
            api.getRoles({}),
        ])
        draft = dataOf(command)
        return command
    }

    async function update() {
        saved = false
        error = null
        try {
            command = await api.updateRegisteredCommand({
                id: params.id,
                registeredCommandData: draft,
            })
            saved = true
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function remove() {
        if (!command) return
        if (confirm(`Delete command ${command.name}?`)) {
            saved = false
            error = null
            try {
                await api.deleteRegisteredCommand({ id: params.id })
                replace('/manage/commands')
            } catch (err) {
                error = await stringifyError(err)
            }
        }
    }
</script>

<div class="container-max-md">
    <Loadable promise={initPromise}>
        {#snippet children()}
            {#if command}
                <div class="page-summary-bar">
                    <div>
                        <h1>{command.name}</h1>
                        <div class="text-muted">command</div>
                    </div>
                </div>

                <CommandFields
                    bind:command={draft}
                    disabled={!$adminPermissions.accessRolesEdit}
                    oninput={() => {
                        saved = false
                    }}
                />

                <h4 class="mt-4">Command line sent</h4>
                <p><code>{commandLine}</code></p>
                {#each paramRules as rule, i (i)}
                    <div class="text-muted small">{rule}</div>
                {/each}

                <h4 class="mt-5">Roles with this command</h4>
                {#if commandRoles.length}
                    <div class="list-group list-group-flush mb-3">
                        {#each commandRoles as role (role.id)}
                            <a
                                class="list-group-item list-group-item-action"
                                href="/manage/access-roles/{role.id}"
                                use:link
                                use:adminRegion={['role', role.id]}
                            >
                                <div>
                                    <strong class="me-auto">
                                        <AdminName
                                            kind="role"
                                            id={role.id}
                                            name={role.name}
                                        />
                                    </strong>
                                    {#if role.description}
                                        <small class="d-block text-muted"
                                            >{role.description}</small
                                        >
                                    {/if}
                                </div>
                            </a>
                        {/each}
                    </div>
                {:else}
                    <Alert color="info">No role has this command</Alert>
                {/if}
            {/if}
        {/snippet}
    </Loadable>

    {#if saved}
        <Alert color="success">Saved</Alert>
    {/if}
    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    <StickyActionBar>
        {#snippet children()}
            <AsyncButton
                color="primary"
                disabled={!$adminPermissions.accessRolesEdit || !command}
                class="ms-auto"
                click={update}
            >
                Update
            </AsyncButton>

            <AsyncButton
                class="ms-2"
                disabled={!$adminPermissions.accessRolesEdit || !command}
                color="danger"
                click={remove}
            >
                Remove
            </AsyncButton>
        {/snippet}
    </StickyActionBar>
</div>
