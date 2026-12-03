<!--
    Appearance mark (fork addition) for the signed-in user: their own mark
    (`self`), or that of one of their targets, by id or by name.
-->
<script lang="ts">
    import MarkView from 'common/appearance-marks/MarkView.svelte'
    import { ensureMyMarks, myMarks } from './appearanceMarks'

    interface Props {
        self?: boolean
        targetId?: string | null
        targetName?: string | null
    }

    const { self = false, targetId, targetName }: Props = $props()

    ensureMyMarks()

    const mark = $derived(
        self
            ? $myMarks.self
            : targetId
              ? $myMarks.byTargetId.get(targetId)
              : targetName
                ? $myMarks.byTargetName.get(targetName)
                : undefined,
    )
</script>

<MarkView {mark} />
