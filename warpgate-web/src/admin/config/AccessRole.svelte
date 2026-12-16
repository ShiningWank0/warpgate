<script lang="ts">
    import { Alert, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import AdminName from 'admin/lib/AdminName.svelte'
    import AppearancePicker from 'admin/lib/AppearancePicker.svelte'
    import {
        api,
        type RegisteredCommandView,
        type Role,
        type RoleCommandsView,
        type Target,
        type User,
    } from 'admin/lib/api'
    import { adminRegion } from 'admin/lib/appearanceMarks'
    import ManagedObjectStatus from 'admin/lib/ManagedObjectStatus.svelte'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import ItemList, { type PaginatedResponse } from 'common/ItemList.svelte'
    import Loadable from 'common/Loadable.svelte'
    import StickyActionBar from 'common/StickyActionBar.svelte'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    import * as rx from 'rxjs'
    import { link, replace } from 'svelte-spa-router'
    import { adminPermissions } from '../lib/store'
    import RoleCommandPicker from './RoleCommandPicker.svelte'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()

    let error: string | null = $state(null)
    let role: Role | undefined = $state()
    setCurrentSidebarSubtitle(() => role?.name)
    const initPromise = init()

    let commands: RoleCommandsView | undefined = $state()
    let registered: RegisteredCommandView[] = $state([])
    let commandsError: string | null = $state(null)
    // The command ids as last loaded or saved, for the unsaved changes
    let savedCommandIds: string[] = $state([])
    let commandsSaved = $state(false)

    const commandChanges = $derived.by(() => {
        const current = commands?.commandIds ?? []
        return {
            added: current.filter(id => !savedCommandIds.includes(id)).length,
            removed: savedCommandIds.filter(id => !current.includes(id)).length,
        }
    })

    async function init() {
        role = await api.getRole({ id: params.id })
        ;[commands, registered] = await Promise.all([
            api.getRoleCommands({ id: params.id }),
            api.getRegisteredCommands(),
        ])
        savedCommandIds = [...commands.commandIds]
        return role
    }

    async function saveCommands() {
        if (!commands) return
        commandsError = null
        commandsSaved = false
        try {
            commands = await api.updateRoleCommands({
                id: params.id,
                roleCommandsView: commands,
            })
            savedCommandIds = [...commands.commandIds]
            commandsSaved = true
            // The heavy switch follows: any command and unmasked secrets
            // make the role heavy. Only these fields, so unsaved edits stay
            if (role) {
                const saved = await api.getRole({ id: params.id })
                role.anyCommand = saved.anyCommand
                role.secretsUnmasked = saved.secretsUnmasked
                role.heavy = saved.heavy
            }
        } catch (err) {
            commandsError = await stringifyError(err)
        }
    }

    function loadUsers(): rx.Observable<PaginatedResponse<User>> {
        return rx
            .from(
                api.getRoleUsers({
                    id: params.id,
                }),
            )
            .pipe(
                rx.map(targets => ({
                    items: targets,
                    offset: 0,
                    total: targets.length,
                })),
            )
    }

    function loadTargets(): rx.Observable<PaginatedResponse<Target>> {
        return rx
            .from(
                api.getRoleTargets({
                    id: params.id,
                }),
            )
            .pipe(
                rx.map(targets => ({
                    items: targets,
                    offset: 0,
                    total: targets.length,
                })),
            )
    }

    let heavyError: string | null = $state(null)

    async function setHeavy(heavy: boolean) {
        if (!role) return
        heavyError = null
        try {
            const saved = await api.updateRoleHeavy({
                id: params.id,
                roleHeavy: { heavy },
            })
            role.heavy = saved.heavy
        } catch (err) {
            heavyError = await stringifyError(err)
        }
    }

    async function update() {
        if (!role) return
        try {
            role = await api.updateRole({
                id: params.id,
                roleDataRequest: role,
            })
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function release() {
        role = await api.releaseRole({ id: params.id })
    }

    async function remove() {
        if (!role) return
        if (confirm(`Delete role ${role.name}?`)) {
            await api.deleteRole(role)
            replace('/manage/access-roles')
        }
    }
</script>

<div class="container-max-md">
    <Loadable promise={initPromise} bind:value={role}>
        {#snippet children(role)}
            <div class="page-summary-bar" use:adminRegion={['role', role.id]}>
                <div>
                    <h1>
                        <AdminName kind="role" id={role.id} name={role.name} />
                    </h1>
                    <div class="text-muted d-flex align-items-center gap-2">
                        role
                    </div>
                    <ManagedObjectStatus provider={role.provider} {release} />
                </div>
            </div>

            <fieldset disabled={!!role.provider}>
                <FormGroup floating label="Name">
                    <Input bind:value={role.name} />
                </FormGroup>

                <FormGroup floating label="Description">
                    <Input bind:value={role.description} />
                </FormGroup>

                <div class="mb-4">
                    <label class="d-flex align-items-center" for="isDefault">
                        <Input
                            id="isDefault"
                            type="switch"
                            bind:checked={role.isDefault}
                        />
                        <div>Automatically assign to all new users</div>
                    </label>
                </div>
            </fieldset>

            {#if commands}
                <h4 class="mt-4">Commands</h4>
                <fieldset disabled={!$adminPermissions.accessRolesEdit}>
                    <label class="d-flex align-items-center" for="anyCommand">
                        <Input
                            id="anyCommand"
                            type="switch"
                            bind:checked={commands.anyCommand}
                            on:change={() => {
                                commandsSaved = false
                            }}
                        />
                        <div>Any command on this role's targets</div>
                    </label>
                    {#if !commands.anyCommand}
                        <div class="ms-4 mt-2">
                            <RoleCommandPicker
                                {registered}
                                bind:selected={commands.commandIds}
                                onchange={() => {
                                    commandsSaved = false
                                }}
                            />
                        </div>
                    {/if}
                    <label
                        class="d-flex align-items-center mt-2"
                        for="secretsUnmasked"
                    >
                        <Input
                            id="secretsUnmasked"
                            type="switch"
                            bind:checked={commands.secretsUnmasked}
                            on:change={() => {
                                commandsSaved = false
                            }}
                        />
                        <div>Do not mask secrets in output</div>
                    </label>
                </fieldset>
                {#if commandsError}
                    <Alert color="danger">{commandsError}</Alert>
                {/if}
                {#if commandsSaved}
                    <Alert color="success" class="mt-2">Saved</Alert>
                {/if}
                <div class="d-flex align-items-center gap-3 mt-2">
                    <AsyncButton
                        color="primary"
                        disabled={!$adminPermissions.accessRolesEdit}
                        click={saveCommands}
                    >
                        Save commands
                    </AsyncButton>
                    {#if commandChanges.added || commandChanges.removed}
                        <span class="text-muted small">
                            Unsaved: {commandChanges.added} to add,
                            {commandChanges.removed}
                            to remove
                        </span>
                    {/if}
                </div>
            {/if}

            <h4 class="mt-4">Requests</h4>
            <label class="d-flex align-items-center" for="heavy">
                <Input
                    id="heavy"
                    type="switch"
                    disabled={!$adminPermissions.accessRolesEdit ||
                        role.anyCommand ||
                        role.secretsUnmasked}
                    checked={role.heavy}
                    on:change={e =>
                        setHeavy((e.target as HTMLInputElement).checked)}
                />
                <div>Heavy role</div>
            </label>
            {#if role.anyCommand || role.secretsUnmasked}
                <small class="text-muted">
                    Always on with any command or unmasked secrets
                </small>
            {/if}
            {#if heavyError}
                <Alert color="danger">{heavyError}</Alert>
            {/if}

            <h4 class="mt-4">Appearance</h4>
            <AppearancePicker
                kind="role"
                id={role.id}
                name={role.name}
                disabled={!$adminPermissions.accessRolesEdit}
            />
        {/snippet}
    </Loadable>

    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    <h4 class="mt-5">Assigned users</h4>

    <ItemList load={loadUsers}>
        {#snippet item(user)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/users/{user.id}"
                use:link
                use:adminRegion={['user', user.id]}
            >
                <div>
                    <strong class="me-auto">
                        <AdminName
                            kind="user"
                            id={user.id}
                            name={user.username}
                        />
                    </strong>
                    {#if user.description}
                        <small class="d-block text-muted"
                            >{user.description}</small
                        >
                    {/if}
                </div>
            </a>
        {/snippet}
        {#snippet empty()}
            <Alert color="info">This role has no users assigned to it</Alert>
        {/snippet}
    </ItemList>

    <h4 class="mt-4">Assigned targets</h4>

    <ItemList load={loadTargets}>
        {#snippet item(target)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/targets/{target.id}"
                use:link
                use:adminRegion={['target', target.id]}
            >
                <div class="me-auto">
                    <strong>
                        <AdminName
                            kind="target"
                            id={target.id}
                            name={target.name}
                        />
                    </strong>
                    {#if target.description}
                        <small class="d-block text-muted"
                            >{target.description}</small
                        >
                    {/if}
                </div>
            </a>
        {/snippet}
        {#snippet empty()}
            <Alert color="info">This role has no targets assigned to it</Alert>
        {/snippet}
    </ItemList>

    <StickyActionBar>
        {#snippet start()}
            <a
                href="/log/access-role/{params.id}"
                use:link
                class="btn btn-secondary"
            >
                Audit log
            </a>
        {/snippet}

        {#snippet children()}
            <AsyncButton
                color="primary"
                disabled={!$adminPermissions.accessRolesEdit ||
                    !!role?.provider}
                class="ms-auto"
                click={update}
            >
                Update
            </AsyncButton>

            <AsyncButton
                class="ms-2"
                disabled={!$adminPermissions.accessRolesDelete ||
                    !!role?.provider}
                color="danger"
                click={remove}
            >
                Remove
            </AsyncButton>
        {/snippet}
    </StickyActionBar>
</div>
