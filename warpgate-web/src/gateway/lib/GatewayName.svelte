<!--
    A name in its colour for the signed-in user (fork addition): their own
    (`self`), or that of one of their targets, by id or by name.
-->
<script lang="ts">
    import MarkedName from 'common/appearance-marks/MarkedName.svelte'
    import { ensureMyMarks, myMarks } from './appearanceMarks'

    interface Props {
        name: string | null | undefined
        self?: boolean
        targetId?: string | null
        /** Look the target up by `name` */
        byName?: boolean
        onlyIfMarked?: boolean
    }

    const {
        name,
        self = false,
        targetId,
        byName = false,
        onlyIfMarked = false,
    }: Props = $props()

    ensureMyMarks()

    const mark = $derived(
        self
            ? $myMarks.self
            : targetId
              ? $myMarks.byTargetId.get(targetId)
              : byName && name
                ? $myMarks.byTargetName.get(name)
                : undefined,
    )
</script>

<MarkedName {mark} {name} {onlyIfMarked} />
