<script lang="ts" module>
    export interface OperationalField {
        /** The setting's name in the configuration file */
        key: string
        label: string
        /** Shown under the input */
        description?: string
    }
</script>

<script lang="ts">
    import { Alert, Button, Input } from '@sveltestrap/sveltestrap'
    import {
        api,
        type OperationalSettingsUpdate,
        type OperationalSettingsView,
    } from 'admin/lib/api'
    import { stringifyError } from 'common/errors'
    import {
        describeFailure,
        formatSeconds,
        parseDuration,
        SETTING_KINDS,
    } from './operationalSettings'

    interface Props {
        fields: OperationalField[]
    }

    let { fields }: Props = $props()

    let view: OperationalSettingsView | null = $state(null)
    /** What the inputs show, by key */
    let shown: Record<string, string | boolean> = $state({})
    /** Whether "Unlimited" is switched on, by key */
    let unlimited: Record<string, boolean> = $state({})
    let error: string | null = $state(null)
    let saved = $state(false)

    function setting(key: string) {
        return view?.settings.find(s => s.key === key)
    }

    /** Puts the value in force into one row's inputs */
    function showRow(next: OperationalSettingsView, key: string) {
        const found = next.settings.find(s => s.key === key)
        const value: unknown = found?.value
        if (SETTING_KINDS[key]?.type === 'switch') {
            shown[key] = value === true
        } else {
            shown[key] =
                value === null || value === undefined ? '' : String(value)
        }
        unlimited[key] = value === null
    }

    function show(next: OperationalSettingsView) {
        view = next
        shown = {}
        unlimited = {}
        for (const field of fields) {
            showRow(next, field.key)
        }
    }

    /** The value to send, or the reason it is refused */
    function toValue(key: string): { value: unknown } | { refused: string } {
        const kind = SETTING_KINDS[key]
        if (!kind || kind.type === 'switch') {
            return { value: shown[key] === true }
        }
        if (kind.type === 'duration' && kind.unlimited && unlimited[key]) {
            return { value: null }
        }
        const text = String(shown[key] ?? '').trim()
        if (kind.type === 'count') {
            const count = /^\d+$/.test(text) ? Number(text) : Number.NaN
            if (Number.isNaN(count) || count < kind.min || count > kind.max) {
                return {
                    refused: __t(
                        `Must be between ${kind.min} and ${kind.max}.`,
                    ),
                }
            }
            return { value: count }
        }
        const seconds = parseDuration(text)
        if (seconds === null) {
            return {
                refused: __t('Not a duration. Example: 30m, 12h, 7d'),
            }
        }
        if (seconds < kind.min || seconds > kind.max) {
            const min = formatSeconds(kind.min)
            const max = formatSeconds(kind.max)
            return { refused: __t(`Must be between ${min} and ${max}.`) }
        }
        return { value: text }
    }

    /** Problems found before sending, by key */
    const problems = $derived.by(() => {
        const found: Record<string, string> = {}
        for (const field of fields) {
            const result = toValue(field.key)
            if ('refused' in result) {
                found[field.key] = result.refused
            }
        }
        return found
    })

    /** Durations are compared by length: `90m` is `1h 30m` */
    function sameValue(a: unknown, b: unknown): boolean {
        if (typeof a === 'string' && typeof b === 'string') {
            return parseDuration(a) === parseDuration(b)
        }
        return JSON.stringify(a) === JSON.stringify(b)
    }

    function changed(): OperationalSettingsUpdate {
        const values: Record<string, unknown> = {}
        for (const field of fields) {
            const result = toValue(field.key)
            if (!('value' in result)) {
                continue
            }
            if (!sameValue(result.value, setting(field.key)?.value)) {
                values[field.key] = result.value
            }
        }
        return { values }
    }

    /** Why a save failed, in the page's language when it is a refusal */
    function failure(e: unknown): Promise<string> {
        const labels: Record<string, string> = {}
        for (const field of fields) {
            labels[field.key] = field.label
        }
        return describeFailure(e, labels, stringifyError)
    }

    async function load() {
        error = null
        try {
            show(await api.getOperationalSettings())
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function send(update: OperationalSettingsUpdate) {
        error = null
        saved = false
        try {
            show(
                await api.updateOperationalSettings({
                    operationalSettingsUpdate: update,
                }),
            )
            saved = true
        } catch (e) {
            error = await failure(e)
        }
    }

    /** Removes one saved value. Only that row is refreshed: what was
     * typed in the other rows and not saved yet stays as it is. */
    async function useFile(key: string) {
        error = null
        saved = false
        try {
            const next = await api.updateOperationalSettings({
                operationalSettingsUpdate: { reset: [key] },
            })
            view = next
            showRow(next, key)
            saved = true
        } catch (e) {
            error = await failure(e)
        }
    }

    load()
</script>

{#if error}
    <Alert color="danger">{error}</Alert>
{/if}
{#if saved}
    <Alert color="success">Saved</Alert>
{/if}

{#if view}
    <form
        onsubmit={e => {
            e.preventDefault()
            if (Object.keys(problems).length === 0) {
                send(changed())
            }
        }}
    >
        {#each fields as field (field.key)}
            {@const kind = SETTING_KINDS[field.key]}
            <div class="row mb-3">
                <label class="col-sm-4 col-form-label" for={field.key}
                    >{field.label}</label
                >
                <div class="col-sm-5">
                    {#if kind?.type === 'switch'}
                        <Input
                            id={field.key}
                            type="switch"
                            checked={shown[field.key] === true}
                            onchange={e =>
                                (shown[field.key] = (
                                    e.target as HTMLInputElement
                                ).checked)}
                        />
                    {:else}
                        {#if kind?.type === 'duration' && kind.unlimited}
                            <Input
                                id={`${field.key}-unlimited`}
                                type="switch"
                                label="Unlimited"
                                checked={unlimited[field.key] === true}
                                onchange={e =>
                                    (unlimited[field.key] = (
                                        e.target as HTMLInputElement
                                    ).checked)}
                            />
                        {/if}
                        {#if !unlimited[field.key]}
                            <Input
                                id={field.key}
                                placeholder={kind?.type === 'duration'
                                    ? 'e.g. 30m, 12h, 7d'
                                    : ''}
                                invalid={problems[field.key] !== undefined}
                                bind:value={shown[field.key]}
                            />
                            {#if problems[field.key]}
                                <div class="invalid-feedback d-block">
                                    {problems[field.key]}
                                </div>
                            {/if}
                        {/if}
                    {/if}
                    {#if field.description}
                        <small class="form-text text-muted"
                            >{field.description}</small
                        >
                    {/if}
                </div>
                <div class="col-sm-3 col-form-label">
                    {#if setting(field.key)?.source === 'web'}
                        <small class="text-muted me-2">Saved here</small>
                        <Button
                            color="link"
                            size="sm"
                            class="p-0"
                            onclick={() => useFile(field.key)}
                            >Use file</Button
                        >
                    {:else}
                        <small class="text-muted">From file</small>
                    {/if}
                </div>
            </div>
        {/each}

        <Button
            color="primary"
            type="submit"
            disabled={Object.keys(problems).length > 0}
            >Save</Button
        >
    </form>
{/if}
