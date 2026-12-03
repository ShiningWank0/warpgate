<!--
    Appearance mark (fork addition) of a user, role or target in the admin UI.
    `ids` shows the marks of several objects of one kind, each once, in order.
-->
<script lang="ts">
    import MarkView from 'common/appearance-marks/MarkView.svelte'
    import {
        adminMarks,
        ensureAdminMarks,
        type MarkKind,
    } from './appearanceMarks'

    interface Props {
        kind: MarkKind
        id?: string | null
        ids?: (string | null | undefined)[]
        onColor?: boolean
    }

    const { kind, id, ids, onColor = false }: Props = $props()

    ensureAdminMarks()

    const shown = $derived([
        ...new Set((ids ?? [id]).filter((x): x is string => !!x)),
    ])
</script>

{#each shown as one (one)}
    <MarkView mark={$adminMarks[kind].get(one)} {onColor} />
{/each}
