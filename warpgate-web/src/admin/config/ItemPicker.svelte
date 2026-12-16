<script lang="ts">
    import { Input } from '@sveltestrap/sveltestrap'
    import type { Snippet } from 'svelte'

    interface Item {
        id: string
        name: string
        description?: string
    }

    interface Props {
        items: Item[]
        selected: string[]
        onchange?: () => void
        /** Show names as code (command names) */
        code?: boolean
        /** Shown when there are no items */
        empty?: Snippet
    }

    let {
        items,
        selected = $bindable(),
        onchange,
        code = false,
        empty,
    }: Props = $props()

    let search = $state('')
    let selectedOnly = $state(false)

    const shown = $derived.by(() => {
        const text = search.trim().toLowerCase()
        return items.filter(
            item =>
                (!selectedOnly || selected.includes(item.id)) &&
                (!text ||
                    item.name.toLowerCase().includes(text) ||
                    (item.description ?? '').toLowerCase().includes(text)),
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
            .map(item => item.id)
            .filter(id => !selected.includes(id))
        set([...selected, ...adding])
    }

    function clearShown() {
        const removing = new Set(shown.map(item => item.id))
        set(selected.filter(id => !removing.has(id)))
    }
</script>

{#if items.length}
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
            of {items.length} selected,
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
{#each shown as item (item.id)}
    <label class="d-flex align-items-center">
        <Input
            type="checkbox"
            checked={selected.includes(item.id)}
            on:change={e =>
                toggle(item.id, (e.target as HTMLInputElement).checked)}
        />
        {#if code}
            <code class="ms-2">{item.name}</code>
        {:else}
            <span class="ms-2">{item.name}</span>
        {/if}
        {#if item.description}
            <small class="text-muted ms-2">{item.description}</small>
        {/if}
    </label>
{:else}
    {#if !items.length}
        {@render empty?.()}
    {/if}
{/each}
