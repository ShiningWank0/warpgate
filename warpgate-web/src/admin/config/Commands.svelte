<script lang="ts">
    import { Alert, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        api,
        type RegisteredCommandData,
        type RegisteredCommandView,
    } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import Loadable from 'common/Loadable.svelte'
    import { adminPermissions } from '../lib/store'

    let commands: RegisteredCommandView[] = $state([])
    let error: string | undefined = $state()
    let draft: RegisteredCommandData = $state(emptyDraft())

    const initPromise = load()

    function emptyDraft(): RegisteredCommandData {
        return { name: '', description: '', program: '', args: '', params: '' }
    }

    async function load() {
        commands = await api.getRegisteredCommands()
        return commands
    }

    async function run(action: () => Promise<unknown>) {
        error = undefined
        try {
            await action()
            await load()
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function create() {
        await run(async () => {
            await api.createRegisteredCommand({ registeredCommandData: draft })
            draft = emptyDraft()
        })
    }

    async function save(command: RegisteredCommandView) {
        await run(() =>
            api.updateRegisteredCommand({
                id: command.id,
                registeredCommandData: command,
            }),
        )
    }

    async function remove(command: RegisteredCommandView) {
        if (confirm(`Delete command ${command.name}?`)) {
            await run(() => api.deleteRegisteredCommand({ id: command.id }))
        }
    }
</script>

{#snippet fields(command: RegisteredCommandData)}
    <fieldset disabled={!$adminPermissions.accessRolesEdit}>
        <FormGroup floating label="Name">
            <Input class="font-monospace" bind:value={command.name} />
        </FormGroup>
        <FormGroup floating label="Description">
            <Input bind:value={command.description} />
        </FormGroup>
        <FormGroup floating label="Program">
            <Input
                class="font-monospace"
                placeholder="/usr/bin/systemctl"
                bind:value={command.program}
            />
        </FormGroup>
        <FormGroup floating label="Arguments">
            <Input
                class="font-monospace"
                placeholder="status --no-pager -- {'{unit}'}"
                bind:value={command.args}
            />
        </FormGroup>
        <FormGroup floating label="Parameters (one name = type per line)">
            <textarea
                class="form-control font-monospace"
                style="height: 6rem"
                bind:value={command.params}
            ></textarea>
        </FormGroup>
    </fieldset>
{/snippet}

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>commands</h1>
    </div>

    <p class="text-muted">
        Roles without "any command" may run only these, as "name key=value".
        Warpgate checks each request and sends the exact command line to the
        target.
    </p>

    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    <Loadable promise={initPromise}>
        {#snippet children()}
            {#each commands as command (command.id)}
                <div class="card mb-3">
                    <div class="card-body">
                        {@render fields(command)}
                        <div class="d-flex gap-2">
                            <AsyncButton
                                color="primary"
                                disabled={!$adminPermissions.accessRolesEdit}
                                click={() => save(command)}
                            >
                                Save
                            </AsyncButton>
                            <AsyncButton
                                color="danger"
                                disabled={!$adminPermissions.accessRolesEdit}
                                click={() => remove(command)}
                            >
                                Remove
                            </AsyncButton>
                        </div>
                    </div>
                </div>
            {:else}
                <Alert color="info">No commands registered</Alert>
            {/each}
        {/snippet}
    </Loadable>

    {#if $adminPermissions.accessRolesEdit}
        <h4 class="mt-4">New command</h4>
        {@render fields(draft)}
        <AsyncButton color="primary" click={create}>Add</AsyncButton>
    {/if}
</div>
