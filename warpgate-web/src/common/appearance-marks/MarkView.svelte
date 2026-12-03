<!--
    Appearance mark (fork addition): the icon tinted with the colour, or a
    coloured dot when there is only a colour. Renders nothing without a mark.
    Decorative: the name next to it carries the meaning.
-->
<script lang="ts">
    import Fa from 'svelte-fa'
    import { cleanMark, colorClass, iconDefinition, type Mark } from './marks'

    interface Props {
        mark: Mark | null | undefined
        /** On a coloured background (badges): sit on a neutral disc */
        onColor?: boolean
    }

    const { mark, onColor = false }: Props = $props()

    const clean = $derived(cleanMark(mark))
    const icon = $derived(iconDefinition(clean?.icon))
    const color = $derived(colorClass(clean?.color))
</script>

{#if clean}
    <span
        class="wg-mark {color ?? ''}"
        class:wg-mark-colored={!!color}
        class:wg-mark-on-color={onColor}
        aria-hidden="true"
    >
        {#if icon}
            <Fa {icon} fw />
        {:else}
            <span class="wg-mark-dot"></span>
        {/if}
    </span>
{/if}

<style>
    .wg-mark {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        flex: none;
        line-height: 1;
        vertical-align: -0.125em;
    }

    .wg-mark-colored {
        color: var(--wg-mark);
    }

    .wg-mark-dot {
        display: inline-block;
        width: 0.65em;
        height: 0.65em;
        margin: 0 0.3em;
        border-radius: 50%;
        background: var(--wg-mark, currentColor);
    }

    .wg-mark-on-color {
        width: 1.5em;
        height: 1.5em;
        border-radius: 50%;
        background: var(--bs-body-bg);
        color: var(--wg-mark, var(--bs-body-color));
        font-size: 0.85em;
        margin-inline-end: 0.35em;
    }

    .wg-mark-on-color .wg-mark-dot {
        margin: 0;
    }
</style>
