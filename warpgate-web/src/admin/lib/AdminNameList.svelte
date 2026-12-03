<!--
    Several names of one kind, comma-separated, each in its colour (fork
    addition). Same text as a plain `names.join(', ')` when nothing is marked.
-->
<script lang="ts">
    import AdminName from './AdminName.svelte'
    import type { MarkKind } from './appearanceMarks'

    interface Props {
        kind: MarkKind
        items: { id: string | null | undefined; name: string | undefined }[]
    }

    const { kind, items }: Props = $props()
</script>

{#each items as item, i (i)}
    {#if i > 0}
        ,
    {/if}
    <AdminName {kind} id={item.id} name={item.name} />
{/each}
