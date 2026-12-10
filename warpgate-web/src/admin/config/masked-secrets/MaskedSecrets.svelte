<script lang="ts">
    import {
        faArrowDown,
        faArrowUp,
        faPlus,
    } from '@fortawesome/free-solid-svg-icons'
    import { Alert, Button, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        api,
        type MaskedSecret,
        type MaskedSecretsState,
        type MaskedSecretValue,
    } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import EmptyState from 'common/EmptyState.svelte'
    import { stringifyError } from 'common/errors'
    import ItemList, { type PaginatedResponse } from 'common/ItemList.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { from, map, type Observable } from 'rxjs'
    import Fa from 'svelte-fa'

    // Values one secret may hold, saved and new together
    const MAX_VALUES = 5

    let error: string | undefined = $state()
    let gen = $state(0)
    // The secret being edited, or 'new'
    let editing: MaskedSecret | 'new' | undefined = $state()
    let name = $state('')
    let replacement = $state('')
    // The saved values the secret keeps, numbered as listed when the edit
    // began. A value is never shown, only its number
    let saved: { n: number; value: MaskedSecretValue }[] = $state([])
    // New values being typed. The order is for display only; the key keeps
    // each field in place when it moves
    let fields: { key: number; value: string }[] = $state([])
    let nextKey = 0

    // The stored values as a whole; never a value
    let secretsState: MaskedSecretsState | undefined = $state()

    // Again after every change
    $effect(() => {
        void gen
        if ($adminPermissions.configEdit) {
            api.getMaskedSecretsState().then(
                s => {
                    secretsState = s
                },
                async e => {
                    error = await stringifyError(e)
                },
            )
        }
    })

    // Empty fields are ignored
    const typed = $derived(fields.map(f => f.value).filter(v => v !== ''))
    // A secret keeps at least one value
    const noValue = $derived(saved.length + typed.length === 0)

    function field() {
        return { key: nextKey++, value: '' }
    }

    function load(): Observable<PaginatedResponse<MaskedSecret>> {
        return from(api.getMaskedSecrets()).pipe(
            map(items => ({ items, offset: 0, total: items.length })),
        )
    }

    function edit(secret: MaskedSecret | 'new') {
        editing = secret
        name = secret === 'new' ? '' : secret.name
        replacement = secret === 'new' ? '' : (secret.replacement ?? '')
        saved =
            secret === 'new'
                ? []
                : secret.values.map((value, i) => ({ n: i + 1, value }))
        fields = secret === 'new' ? [field()] : []
        error = undefined
    }

    function close() {
        editing = undefined
        fields = []
        saved = []
    }

    function move(index: number, to: number) {
        const moved = [...fields]
        const [f] = moved.splice(index, 1)
        if (f) {
            moved.splice(to, 0, f)
        }
        fields = moved
    }

    async function save() {
        error = undefined
        try {
            if (editing === 'new') {
                await api.createMaskedSecret({
                    createMaskedSecretRequest: {
                        name,
                        values: typed,
                        replacement,
                    },
                })
            } else if (editing) {
                const kept = new Set(saved.map(s => s.value.id))
                await api.updateMaskedSecret({
                    id: editing.id,
                    updateMaskedSecretRequest: {
                        name,
                        replacement,
                        addValues: typed,
                        removeValues: editing.values
                            .map(v => v.id)
                            .filter(id => !kept.has(id)),
                    },
                })
            }
            close()
            gen++
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function remove(secret: MaskedSecret) {
        if (!confirm('Delete this masked secret?')) {
            return
        }
        error = undefined
        try {
            await api.deleteMaskedSecret({ id: secret.id })
            gen++
        } catch (e) {
            error = await stringifyError(e)
        }
    }
</script>

<div class="page-summary-bar">
    <h1>masked secrets</h1>
    {#if $adminPermissions.configEdit}
        <Button class="ms-auto" color="primary" onclick={() => edit('new')}>
            Add a masked secret
        </Button>
    {/if}
</div>

<p class="text-muted">
    Every occurrence of these values in SSH shell and exec output, recordings
    and logs is replaced with its replacement text, or [NAME] when it has none.
    Names and replacement texts are visible to anyone who sees the output.
    Values are never shown again.
</p>

{#if error}
    <Alert color="danger">{error}</Alert>
{/if}

<PermissionGate
    perm="configEdit"
    message="You have no permission to manage masked secrets."
>
    {#if secretsState}
        {@const undecryptable = secretsState.undecryptableValues}
        {#if !secretsState.encryptionKeyInForce}
            <Alert color="warning">
                No encryption key is in force: new values are stored
                unencrypted.
            </Alert>
        {/if}
        {#if undecryptable > 0}
            <Alert color="danger">
                Values that cannot be decrypted, so not masked: {undecryptable}
            </Alert>
        {/if}
    {/if}
    {#if editing}
        <form
            class="mb-4"
            onsubmit={e => {
                e.preventDefault()
                save()
            }}
        >
            <FormGroup floating label="Name">
                <Input
                    type="text"
                    required
                    pattern="[A-Za-z0-9._\-]+"
                    maxlength={64}
                    bind:value={name}
                />
            </FormGroup>
            <FormGroup floating label="Replacement (empty: [NAME])">
                <Input
                    type="text"
                    autocomplete="off"
                    spellcheck={false}
                    pattern="[A-Za-z0-9._<>\[\]\-]*"
                    maxlength={32}
                    bind:value={replacement}
                />
            </FormGroup>
            <div class="mb-3">
                <div class="form-label">Values (up to 5)</div>
                {#each saved as s (s.value.id)}
                    <div class="d-flex align-items-center gap-2 mb-2">
                        <span class="flex-grow-1">Saved value {s.n}</span>
                        <Button
                            type="button"
                            color="link"
                            size="sm"
                            onclick={() => {
                                saved = saved.filter(
                                    x => x.value.id !== s.value.id,
                                )
                            }}
                        >
                            Delete
                        </Button>
                    </div>
                {/each}
                {#each fields as f, index (f.key)}
                    <div class="d-flex align-items-start gap-2 mb-2">
                        <Input
                            type="textarea"
                            rows={2}
                            autocomplete="off"
                            spellcheck={false}
                            placeholder="Value (at least 8 bytes)"
                            bind:value={f.value}
                        />
                        {#if fields.length > 1}
                            <Button
                                type="button"
                                color="link"
                                size="sm"
                                title="Move up"
                                aria-label="Move up"
                                disabled={index === 0}
                                onclick={() => move(index, index - 1)}
                            >
                                <Fa icon={faArrowUp} />
                            </Button>
                            <Button
                                type="button"
                                color="link"
                                size="sm"
                                title="Move down"
                                aria-label="Move down"
                                disabled={index === fields.length - 1}
                                onclick={() => move(index, index + 1)}
                            >
                                <Fa icon={faArrowDown} />
                            </Button>
                        {/if}
                        {#if fields.length > 1 || editing !== 'new'}
                            <Button
                                type="button"
                                color="link"
                                size="sm"
                                onclick={() => {
                                    fields = fields.filter(x => x.key !== f.key)
                                }}
                            >
                                Delete
                            </Button>
                        {/if}
                    </div>
                {/each}
                <Button
                    type="button"
                    color="secondary"
                    size="sm"
                    disabled={saved.length + fields.length >= MAX_VALUES}
                    onclick={() => {
                        fields = [...fields, field()]
                    }}
                >
                    <Fa icon={faPlus} class="me-1" />
                    Add a value
                </Button>
            </div>
            {#if noValue && editing !== 'new'}
                <p class="text-danger small">Keep or add at least one value.</p>
            {/if}
            <div class="d-flex gap-2">
                <Button type="submit" color="primary" disabled={noValue}>
                    Save
                </Button>
                <Button type="button" color="secondary" onclick={close}>
                    Cancel
                </Button>
            </div>
        </form>
    {/if}

    {#key gen}
        <ItemList {load} showSearch={false}>
            {#snippet item(secret)}
                <div
                    class="list-group-item px-0 d-flex align-items-center gap-2"
                >
                    <strong>{secret.name}</strong>
                    <code>
                        {secret.replacement ?? `[${secret.name.toUpperCase()}]`}
                    </code>
                    <span class="text-muted small">
                        changed <RelativeDate date={secret.updated} />
                    </span>
                    <Button
                        class="ms-auto"
                        color="link px-0"
                        onclick={e => {
                            e.preventDefault()
                            edit(secret)
                        }}
                    >
                        Edit
                    </Button>
                    <Button
                        class="ms-3"
                        color="link px-0"
                        onclick={e => {
                            e.preventDefault()
                            remove(secret)
                        }}
                    >
                        Delete
                    </Button>
                </div>
            {/snippet}
            {#snippet empty()}
                <EmptyState
                    title="None yet"
                    hint="Register a password or token to keep it out of session output"
                />
            {/snippet}
        </ItemList>
    {/key}
</PermissionGate>
