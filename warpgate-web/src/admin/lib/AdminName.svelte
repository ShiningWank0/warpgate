<!-- A user, role or target name in the admin UI, in its colour (fork addition) -->
<script lang="ts">
    import MarkedName from 'common/appearance-marks/MarkedName.svelte'
    import {
        adminMarks,
        ensureAdminMarks,
        type MarkKind,
    } from './appearanceMarks'

    interface Props {
        kind: MarkKind
        id: string | null | undefined
        name: string | null | undefined
        bare?: boolean
    }

    const { kind, id, name, bare = false }: Props = $props()

    ensureAdminMarks()
</script>

<MarkedName mark={id ? $adminMarks[kind].get(id) : undefined} {name} {bare} />
