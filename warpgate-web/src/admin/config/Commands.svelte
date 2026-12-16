<script lang="ts">
    import { Alert, DropdownItem } from '@sveltestrap/sveltestrap'
    import { api, type RegisteredCommandView } from 'admin/lib/api'
    import EmptyState from 'common/EmptyState.svelte'
    import { stringifyError } from 'common/errors'
    import { downloadBlob } from 'common/helpers'
    import ItemList, {
        type Column,
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import ListOverflowMenu from 'common/ListOverflowMenu.svelte'
    import { from, map, type Observable } from 'rxjs'
    import { link, push } from 'svelte-spa-router'
    import { adminPermissions } from '../lib/store'

    let count: number | undefined = $state()
    let error: string | undefined = $state()

    // The list has no pages, so it is read once and searched here
    const commandsPromise = api.getRegisteredCommands().then(commands => {
        count = commands.length
        return commands
    })

    const columns: Column<RegisteredCommandView>[] = [
        { id: 'name', cell: nameCell },
        {
            id: 'description',
            label: 'Description',
            cell: descriptionCell,
            grow: true,
            class: 'text-truncate text-muted small',
        },
        {
            id: 'commandLine',
            label: 'Command line',
            hiddenByDefault: true,
            cell: commandLineCell,
            grow: true,
            class: 'text-truncate text-muted small font-monospace',
        },
        { id: 'spacer', spacer: true },
        {
            id: 'targets',
            label: 'Targets',
            hiddenByDefault: true,
            cell: targetsCell,
            class: 'text-muted small text-end',
        },
        {
            id: 'roles',
            label: 'Roles',
            cell: rolesCell,
            class: 'text-muted small text-end',
        },
    ]

    function commandLine(command: RegisteredCommandView): string {
        return [command.program, command.args]
            .filter(part => part.trim())
            .join(' ')
    }

    function matches(command: RegisteredCommandView, search: string): boolean {
        const fields = [
            command.name,
            command.description,
            command.program,
            command.args,
            ...command.roles.map(role => role.name),
            ...command.targets.map(target => target.name),
        ]
        return fields.some(field => field.toLowerCase().includes(search))
    }

    async function exportCommands() {
        error = undefined
        try {
            const file = await api.exportRegisteredCommands()
            downloadBlob(
                `${JSON.stringify(file, null, 2)}\n`,
                'warpgate-commands.json',
            )
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    function getCommands(
        options: LoadOptions,
    ): Observable<PaginatedResponse<RegisteredCommandView>> {
        const search = options.search?.trim().toLowerCase() ?? ''
        return from(commandsPromise).pipe(
            map(commands => {
                const items = search
                    ? commands.filter(c => matches(c, search))
                    : commands
                return { items, offset: 0, total: items.length }
            }),
        )
    }
</script>

{#snippet nameCell(command: RegisteredCommandView)}
    <strong>{command.name}</strong>
{/snippet}

{#snippet descriptionCell(command: RegisteredCommandView)}
    {command.description}
{/snippet}

{#snippet commandLineCell(command: RegisteredCommandView)}
    {commandLine(command)}
{/snippet}

{#snippet targetsCell(command: RegisteredCommandView)}
    {#if command.allTargets}
        All
    {:else if command.targets.length}
        {command.targets.map(target => target.name).join(', ')}
    {:else}
        <span class="badge bg-secondary">No target</span>
    {/if}
{/snippet}

{#snippet rolesCell(command: RegisteredCommandView)}
    {#if command.roles.length}
        {command.roles.map(role => role.name).join(', ')}
    {:else}
        <span class="badge bg-secondary">No role</span>
    {/if}
{/snippet}

<div>
    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    <div class="page-summary-bar">
        <div>
            <h1>commands</h1>
            {#if count !== undefined}
                <div class="text-muted">
                    {count}
                    command{count === 1 ? '' : 's'}. Roles without "any command"
                    can run them.
                </div>
            {/if}
        </div>
        <a
            class="btn btn-primary ms-auto"
            href="/manage/commands/create"
            class:disabled={!$adminPermissions.accessRolesEdit}
            use:link
        >
            Add a command
        </a>
    </div>

    <ItemList
        load={getCommands}
        {columns}
        storageKey="admin-commands"
        showSearch={true}
    >
        {#snippet header(_items, groupControls, columnControls)}
            <ListOverflowMenu {groupControls} {columnControls}>
                <DropdownItem onclick={exportCommands}>Export</DropdownItem>
                <DropdownItem
                    disabled={!$adminPermissions.accessRolesEdit}
                    onclick={() => push('/manage/commands/import')}
                >
                    Import
                </DropdownItem>
            </ListOverflowMenu>
        {/snippet}
        {#snippet empty()}
            <EmptyState title="No commands registered" />
        {/snippet}
        {#snippet item(command, cells)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/commands/{command.id}"
                use:link
            >
                {@render cells(command)}
            </a>
        {/snippet}
    </ItemList>
</div>
