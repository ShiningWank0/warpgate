<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import type { RegisteredCommandView } from 'admin/lib/api'
    import ItemPicker from './ItemPicker.svelte'

    interface Props {
        registered: RegisteredCommandView[]
        selected: string[]
        onchange?: () => void
    }

    let { registered, selected = $bindable(), onchange }: Props = $props()
</script>

<ItemPicker items={registered} bind:selected {onchange} code>
    {#snippet empty()}
        <Alert color="info"
            >No commands registered. Without any, this role allows nothing on
            its targets.</Alert
        >
    {/snippet}
</ItemPicker>
