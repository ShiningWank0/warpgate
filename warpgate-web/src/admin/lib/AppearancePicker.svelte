<!--
    Appearance mark picker (fork addition): a colour for a user, role or
    target, and an icon for a user or target. Saves on every choice. Each
    group is a set of native radio buttons, so arrow keys move within it.
-->
<script lang="ts">
    import { faBan } from '@fortawesome/free-solid-svg-icons'
    import MarkedName from 'common/appearance-marks/MarkedName.svelte'
    import {
        colorClass,
        colorLabel,
        iconDefinition,
        iconLabel,
        MARK_COLORS,
        MARK_ICONS,
        type MarkColor,
        type MarkIcon,
    } from 'common/appearance-marks/marks'
    import { stringifyError } from 'common/errors'
    import Fa from 'svelte-fa'
    import {
        adminMarks,
        ensureAdminMarks,
        type MarkKind,
        saveAdminMark,
    } from './appearanceMarks'

    interface Props {
        kind: MarkKind
        id: string
        /** Shown in the preview */
        name: string
        disabled?: boolean
    }

    const { kind, id, name, disabled = false }: Props = $props()

    const withIcon = $derived(kind !== 'role')
    const groupName = $derived(`wg-mark-${kind}-${id}`)

    let loaded = $state(false)
    let color = $state<MarkColor | undefined>()
    let icon = $state<MarkIcon | undefined>()
    let status = $state('')
    let error = $state('')
    let saveCounter = 0

    ensureAdminMarks().then(() => {
        const current = $adminMarks[kind].get(id)
        color = current?.color ?? undefined
        icon = current?.icon ?? undefined
        loaded = true
    })

    async function save() {
        const mine = ++saveCounter
        status = ''
        error = ''
        try {
            await saveAdminMark(kind, id, {
                color,
                icon: withIcon ? icon : undefined,
            })
            if (mine === saveCounter) {
                status = __t('Saved')
            }
        } catch (err) {
            if (mine === saveCounter) {
                error = await stringifyError(err as never)
            }
        }
    }
</script>

<fieldset class="wg-appearance" disabled={disabled || !loaded}>
    <div class="mb-3">
        <div class="form-label" id="{groupName}-color-label">Color</div>
        <div
            class="choices"
            role="radiogroup"
            aria-labelledby="{groupName}-color-label"
        >
            <label class="choice" title="None">
                <input
                    type="radio"
                    class="visually-hidden"
                    name="{groupName}-color"
                    value=""
                    checked={!color}
                    onchange={() => {
                        color = undefined
                        save()
                    }}
                >
                <span class="face"><Fa icon={faBan} fw /></span>
                <span class="visually-hidden">None</span>
            </label>
            {#each MARK_COLORS as value (value)}
                <label class="choice" title={colorLabel(value)}>
                    <input
                        type="radio"
                        class="visually-hidden"
                        name="{groupName}-color"
                        {value}
                        checked={color === value}
                        onchange={() => {
                            color = value
                            save()
                        }}
                    >
                    <span class="face {colorClass(value)}">
                        <span class="swatch"></span>
                    </span>
                    <span class="visually-hidden">{colorLabel(value)}</span>
                </label>
            {/each}
        </div>
    </div>

    {#if withIcon}
        <div class="mb-3">
            <div class="form-label" id="{groupName}-icon-label">Icon</div>
            <div
                class="choices"
                role="radiogroup"
                aria-labelledby="{groupName}-icon-label"
            >
                <label class="choice" title="None">
                    <input
                        type="radio"
                        class="visually-hidden"
                        name="{groupName}-icon"
                        value=""
                        checked={!icon}
                        onchange={() => {
                            icon = undefined
                            save()
                        }}
                    >
                    <span class="face"><Fa icon={faBan} fw /></span>
                    <span class="visually-hidden">None</span>
                </label>
                {#each MARK_ICONS as value (value)}
                    {@const definition = iconDefinition(value)}
                    <label class="choice" title={iconLabel(value)}>
                        <input
                            type="radio"
                            class="visually-hidden"
                            name="{groupName}-icon"
                            {value}
                            checked={icon === value}
                            onchange={() => {
                                icon = value
                                save()
                            }}
                        >
                        <span class="face {colorClass(color) ?? ''}">
                            {#if definition}
                                <Fa icon={definition} fw />
                            {/if}
                        </span>
                        <span class="visually-hidden">{iconLabel(value)}</span>
                    </label>
                {/each}
            </div>
        </div>
    {/if}

    <div class="d-flex align-items-center gap-2">
        <span class="small text-muted">Preview:</span>
        <MarkedName
            mark={{ color, icon: withIcon ? icon : undefined }}
            {name}
        />
        <span class="small text-muted ms-auto" role="status" aria-live="polite"
            >{status}</span
        >
    </div>
    {#if error}
        <div class="text-danger small mt-2" role="alert">{error}</div>
    {/if}
</fieldset>

<style>
    .wg-appearance {
        margin: 0;
        padding: 0;
        border: 0;
    }

    .choices {
        display: flex;
        flex-wrap: wrap;
        gap: 0.25rem;
    }

    .choice {
        cursor: pointer;
    }

    fieldset:disabled .choice {
        cursor: default;
        opacity: 0.6;
    }

    .face {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 2rem;
        height: 2rem;
        border: 1px solid var(--bs-border-color);
        border-radius: 0.375rem;
        color: var(--wg-mark-text, var(--bs-body-color));
        background: var(--wg-mark-soft, transparent);
    }

    .swatch {
        width: 1rem;
        height: 1rem;
        border-radius: 50%;
        background: var(--wg-mark-edge);
    }

    input:checked + .face {
        border: 2px solid var(--bs-body-color);
    }

    input:focus-visible + .face {
        outline: 2px solid var(--bs-body-color);
        outline-offset: 2px;
    }

    .choice:hover .face {
        border-color: var(--bs-body-color);
    }
</style>
