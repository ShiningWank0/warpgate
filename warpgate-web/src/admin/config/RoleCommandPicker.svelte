<script lang="ts">
    import { Alert, Input } from '@sveltestrap/sveltestrap'
    import type { RegisteredCommandView } from 'admin/lib/api'

    interface Props {
        registered: RegisteredCommandView[]
        selected: string[]
        onchange?: () => void
    }

    let { registered, selected = $bindable(), onchange }: Props = $props()

    let search = $state('')
    let selectedOnly = $state(false)

    const shown = $derived.by(() => {
        const text = search.trim().toLowerCase()
        return registered.filter(
            command =>
                (!selectedOnly || selected.includes(command.id)) &&
                (!text ||
                    command.name.toLowerCase().includes(text) ||
                    command.description.toLowerCase().includes(text)),
        )
    })

    function set(ids: string[]) {
        selected = ids
        onchange?.()
    }

    function toggle(id: string, checked: boolean) {
        set(checked ? [...selected, id] : selected.filter(c => c !== id))
    }

    function selectShown() {
        const adding = shown
            .map(command => command.id)
            .filter(id => !selected.includes(id))
        set([...selected, ...adding])
    }

    function clearShown() {
        const removing = new Set(shown.map(command => command.id))
        set(selected.filter(id => !removing.has(id)))
    }
</script>

{#if registered.length}
    <div class="d-flex align-items-center mb-2 gap-2">
        <Input
            bind:value={search}
            placeholder="Search..."
            class="flex-grow-1"
        />
        <button
            class="btn btn-secondary text-nowrap"
            type="button"
            onclick={selectShown}
        >
            Select all shown
        </button>
        <button
            class="btn btn-secondary text-nowrap"
            type="button"
            onclick={clearShown}
        >
            Clear all shown
        </button>
    </div>
    <div class="d-flex align-items-center mb-2">
        <div class="text-muted small me-auto">
            {selected.length}
            of {registered.length} selected,
            {shown.length}
            shown
        </div>
        <label class="d-flex align-items-center small">
            <input
                class="form-check-input me-2 mt-0"
                type="checkbox"
                bind:checked={selectedOnly}
            >
            Selected only
        </label>
    </div>
{/if}
{#each shown as command (command.id)}
    <label class="d-flex align-items-center">
        <Input
            type="checkbox"
            checked={selected.includes(command.id)}
            on:change={e =>
                toggle(command.id, (e.target as HTMLInputElement).checked)}
        />
        <code class="ms-2">{command.name}</code>
        {#if command.description}
            <small class="text-muted ms-2">{command.description}</small>
        {/if}
    </label>
{:else}
    {#if !registered.length}
        <Alert color="info"
            >No commands registered. Without any, this role allows nothing on
            its targets.</Alert
        >
    {/if}
{/each}
