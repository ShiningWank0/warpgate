<script lang="ts">
    import { Alert, Button, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import { api, type MaskedSecret } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import EmptyState from 'common/EmptyState.svelte'
    import { stringifyError } from 'common/errors'
    import ItemList, { type PaginatedResponse } from 'common/ItemList.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { from, map, type Observable } from 'rxjs'

    let error: string | undefined = $state()
    let gen = $state(0)
    // The secret being edited, or 'new'. A value typed here is never shown
    // again once saved
    let editing: MaskedSecret | 'new' | undefined = $state()
    let name = $state('')
    let value = $state('')
    let replacement = $state('')

    function load(): Observable<PaginatedResponse<MaskedSecret>> {
        return from(api.getMaskedSecrets()).pipe(
            map(items => ({ items, offset: 0, total: items.length })),
        )
    }

    function edit(secret: MaskedSecret | 'new') {
        editing = secret
        name = secret === 'new' ? '' : secret.name
        replacement = secret === 'new' ? '' : (secret.replacement ?? '')
        value = ''
        error = undefined
    }

    function close() {
        editing = undefined
        value = ''
    }

    async function save() {
        error = undefined
        try {
            if (editing === 'new') {
                await api.createMaskedSecret({
                    createMaskedSecretRequest: { name, value, replacement },
                })
            } else if (editing) {
                await api.updateMaskedSecret({
                    id: editing.id,
                    updateMaskedSecretRequest: {
                        name,
                        value: value === '' ? undefined : value,
                        replacement,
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
            <FormGroup>
                {#if editing === 'new'}
                    <Input
                        type="textarea"
                        rows={3}
                        autocomplete="off"
                        spellcheck={false}
                        required
                        placeholder="Value (at least 8 bytes)"
                        bind:value
                    />
                {:else}
                    <Input
                        type="textarea"
                        rows={3}
                        autocomplete="off"
                        spellcheck={false}
                        placeholder="New value (leave empty to keep the current one)"
                        bind:value
                    />
                {/if}
            </FormGroup>
            <div class="d-flex gap-2">
                <Button type="submit" color="primary">Save</Button>
                <Button color="secondary" onclick={close}>Cancel</Button>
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
