<script lang="ts" module>
    export interface Field {
        key: string
        label: string
        /** `post`: a kind's switch; unset, it is on when `channel` is set */
        kind: 'bool' | 'post' | 'language' | 'text' | 'list'
        /** For `post`: the key of the kind's channel */
        channel?: string
    }

    export interface Token {
        key: string
        label: string
    }
</script>

<script lang="ts">
    import { Alert, Button, Input } from '@sveltestrap/sveltestrap'
    import {
        api,
        type ChatSettingsUpdate,
        type ChatSettingsView,
    } from 'admin/lib/api'
    import BackgroundTaskStopped from 'admin/lib/BackgroundTaskStopped.svelte'
    import { stringifyError } from 'common/errors'

    interface Props {
        integration: 'discord' | 'slack'
        fields: Field[]
        tokens: Token[]
    }

    let { integration, fields, tokens }: Props = $props()

    let view: ChatSettingsView | null = $state(null)
    /** What the inputs show, by key */
    let shown: Record<string, string | boolean> = $state({})
    /** Tokens typed in, by key; empty leaves the token as it is */
    let typed: Record<string, string> = $state({})
    let error: string | null = $state(null)
    let saved = $state(false)

    /** Whether a kind is posted, as the server decides it */
    function postInForce(
        value: unknown,
        channel: string | boolean | undefined,
    ): boolean {
        if (value === true || value === false) {
            return value
        }
        return String(channel ?? '').trim() !== ''
    }

    function fromValue(field: Field, value: unknown): string | boolean {
        if (field.kind === 'bool') {
            return value === true
        }
        if (field.kind === 'post') {
            return postInForce(
                value,
                fromValue(
                    { key: '', label: '', kind: 'text' },
                    setting(field.channel ?? '')?.value,
                ),
            )
        }
        if (field.kind === 'list') {
            return Array.isArray(value) ? value.join('\n') : ''
        }
        return value === null || value === undefined ? '' : String(value)
    }

    function toValue(field: Field, input: string | boolean): unknown {
        if (field.kind === 'bool' || field.kind === 'post') {
            return input === true
        }
        const text = String(input).trim()
        if (field.kind === 'list') {
            return text
                .split(/[\n,]/)
                .map(s => s.trim())
                .filter(s => s.length > 0)
        }
        if (field.kind === 'language') {
            return text
        }
        // Empty means "not set"
        return text === '' ? null : text
    }

    function show(next: ChatSettingsView) {
        view = next
        const values: Record<string, string | boolean> = {}
        for (const field of fields) {
            const setting = next.settings.find(s => s.key === field.key)
            values[field.key] = fromValue(field, setting?.value)
        }
        shown = values
        typed = {}
    }

    function setting(key: string) {
        return view?.settings.find(s => s.key === key)
    }

    function token(key: string) {
        return view?.tokens.find(t => t.key === key)
    }

    async function load() {
        error = null
        try {
            show(
                integration === 'discord'
                    ? await api.getDiscordSettings()
                    : await api.getSlackSettings(),
            )
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function send(update: ChatSettingsUpdate) {
        error = null
        saved = false
        try {
            show(
                integration === 'discord'
                    ? await api.updateDiscordSettings({
                          chatSettingsUpdate: update,
                      })
                    : await api.updateSlackSettings({
                          chatSettingsUpdate: update,
                      }),
            )
            saved = true
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    function changed(): ChatSettingsUpdate {
        const values: Record<string, unknown> = {}
        for (const field of fields) {
            if (field.kind === 'post') {
                // Saved only when what is shown differs from what would be
                // in force with the channel as it is shown now
                const after = shown[field.key] === true
                const inForce = postInForce(
                    setting(field.key)?.value,
                    shown[field.channel ?? ''],
                )
                if (after !== inForce) {
                    values[field.key] = after
                }
                continue
            }
            const before = JSON.stringify(
                toValue(field, fromValue(field, setting(field.key)?.value)),
            )
            const after = toValue(field, shown[field.key] ?? '')
            if (JSON.stringify(after) !== before) {
                values[field.key] = after
            }
        }
        const newTokens: Record<string, string> = {}
        for (const t of tokens) {
            const value = (typed[t.key] ?? '').trim()
            if (value) {
                newTokens[t.key] = value
            }
        }
        return { values, tokens: newTokens }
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
    {#if view.state === 'running'}
        {#if view.reason}
            <Alert color="warning">Running: {view.reason}</Alert>
        {:else}
            <Alert color="success">Running</Alert>
        {/if}
    {:else if view.state === 'stopped' && view.stopped}
        <BackgroundTaskStopped
            task={integration}
            stopped={view.stopped}
            onstarted={load}
        />
    {:else if view.state === 'failed'}
        <Alert color="danger">Not running: {view.reason}</Alert>
    {:else}
        <Alert color="secondary">Off</Alert>
    {/if}
    {#if view.givenUpRecently > 0}
        <Alert color="warning">
            Posts given up (last 7 days): {view.givenUpRecently}
        </Alert>
    {/if}

    <form
        onsubmit={e => {
            e.preventDefault()
            send(changed())
        }}
    >
        {#each fields as field (field.key)}
            <div class="row mb-3 align-items-center">
                <label class="col-sm-4 col-form-label" for={field.key}
                    >{field.label}</label
                >
                <div class="col-sm-5">
                    {#if field.kind === 'bool' || field.kind === 'post'}
                        <Input
                            id={field.key}
                            type="switch"
                            checked={shown[field.key] === true}
                            onchange={e =>
                                (shown[field.key] = (
                                    e.target as HTMLInputElement
                                ).checked)}
                        />
                    {:else if field.kind === 'language'}
                        <Input
                            id={field.key}
                            type="select"
                            bind:value={shown[field.key]}
                        >
                            <option value="en">English</option>
                            <option value="ja">日本語</option>
                        </Input>
                    {:else if field.kind === 'list'}
                        <Input
                            id={field.key}
                            type="textarea"
                            rows={3}
                            bind:value={shown[field.key]}
                        />
                    {:else}
                        <Input id={field.key} bind:value={shown[field.key]} />
                    {/if}
                </div>
                <div class="col-sm-3">
                    {#if setting(field.key)?.source === 'web'}
                        <small class="text-muted me-2">Saved here</small>
                        <Button
                            color="link"
                            size="sm"
                            class="p-0"
                            onclick={() => send({ reset: [field.key] })}
                            >Use file</Button
                        >
                    {:else}
                        <small class="text-muted">From file</small>
                    {/if}
                </div>
            </div>
        {/each}

        {#each tokens as t (t.key)}
            <div class="row mb-3 align-items-center">
                <label class="col-sm-4 col-form-label" for={t.key}
                    >{t.label}</label
                >
                <div class="col-sm-5">
                    <Input
                        id={t.key}
                        type="password"
                        autocomplete="off"
                        placeholder="Unchanged"
                        bind:value={typed[t.key]}
                    />
                </div>
                <div class="col-sm-3">
                    {#if token(t.key)?.source === 'web'}
                        <small class="text-muted me-2">Saved here</small>
                        <Button
                            color="link"
                            size="sm"
                            class="p-0"
                            onclick={() => send({ resetTokens: [t.key] })}
                            >Remove</Button
                        >
                    {:else if token(t.key)?.source === 'file'}
                        <small class="text-muted">From file</small>
                    {:else if token(t.key)?.source === 'environment'}
                        <small class="text-muted"
                            >From environment variable</small
                        >
                    {:else}
                        <small class="text-danger">Not set</small>
                    {/if}
                </div>
            </div>
        {/each}

        <Button color="primary" type="submit">Save</Button>
    </form>
{/if}
