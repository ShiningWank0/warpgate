<!--
    Appearance mark (fork addition): a name in its object's colour, as a chip
    with the icon, or the icon before the name when there is no colour.
    Without a mark this is the bare name, exactly as before.
-->
<script lang="ts">
    import Fa from 'svelte-fa'
    import { cleanMark, colorClass, iconDefinition, type Mark } from './marks'

    interface Props {
        mark: Mark | null | undefined
        name: string | null | undefined
        /** Inside an element that is tinted already (a badge): no chip */
        bare?: boolean
        /** Render nothing at all when there is no mark */
        onlyIfMarked?: boolean
    }

    const { mark, name, bare = false, onlyIfMarked = false }: Props = $props()

    const clean = $derived(cleanMark(mark))
    const icon = $derived(iconDefinition(clean?.icon))
    const color = $derived(bare ? undefined : colorClass(clean?.color))
</script>

{#if color}
    <span class="wg-chip {color}"
        >{#if icon}
            <Fa {icon} fw />
        {/if}
        <span>{name ?? ''}</span></span
    >
{:else if icon}
    <span class="wg-named"><Fa {icon} fw /><span>{name ?? ''}</span></span>
{:else if !onlyIfMarked || clean}
    {name ?? ''}
{/if}
