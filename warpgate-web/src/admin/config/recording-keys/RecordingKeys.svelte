<script lang="ts">
    import { Alert, Button, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        api,
        type RecordingEncryptionState,
        type RecordingKey,
        type RecordingKeyKind,
    } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import { stringifyError } from 'common/errors'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { onMount } from 'svelte'

    let current: RecordingEncryptionState | undefined = $state()
    let error: string | undefined = $state()
    let adding = $state(false)
    let kind: RecordingKeyKind | undefined = $state()
    let label = $state('')
    let publicKey = $state('')

    async function run(action: () => Promise<void>) {
        error = undefined
        try {
            await action()
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function load() {
        current = await api.getRecordingEncryption()
        kind ??= current.kinds[0]?.kind
    }

    onMount(() => run(load))

    /** The fingerprint as shown: its first 16 hex digits in groups of 4 */
    function short(fingerprint: string): string {
        return fingerprint.slice(0, 16).replace(/(.{4})(?!$)/g, '$1 ')
    }

    function add() {
        return run(async () => {
            if (!kind) {
                return
            }
            await api.createRecordingKey({
                createRecordingKeyRequest: { kind, label, publicKey },
            })
            adding = false
            label = ''
            publicKey = ''
            await load()
        })
    }

    function remove(key: RecordingKey) {
        if (
            !confirm(
                `Remove the key "${key.label}"? Recordings encrypted to it stay readable only with its private key.`,
            )
        ) {
            return
        }
        return run(async () => {
            await api.deleteRecordingKey({ id: key.id })
            await load()
        })
    }

    function setEnabled(input: HTMLInputElement) {
        const enabled = input.checked
        if (!enabled && !confirm('Stop encrypting new recordings?')) {
            // Nothing is sent; the switch shows the setting in force again
            input.checked = true
            return
        }
        return run(async () => {
            current = await api.setRecordingEncryption({
                setRecordingEncryptionRequest: { enabled },
            })
        })
    }
</script>

<div class="page-summary-bar">
    <h1>recording encryption</h1>
</div>

<p class="text-muted">
    New recordings are encrypted to these public keys. Warpgate cannot read
    them; download the files and decrypt them with your own key.
    <a href="/@warpgate/#/docs/recording-encryption">How it works</a>
</p>

{#if error}
    <Alert color="danger">{error}</Alert>
{/if}

<PermissionGate
    perm="configEdit"
    message="You have no permission to manage recording encryption."
>
    {#if current}
        {#if current.enabled}
            <Alert color="success">
                New recordings are encrypted to {current.keys.length}
                {current.keys.length === 1 ? 'key' : 'keys'}.
            </Alert>
        {:else if current.keys.length === 0}
            <Alert color="warning">
                Recordings are not encrypted: no key is registered.
            </Alert>
        {:else}
            <Alert color="warning">
                Recordings are not encrypted: encryption is off.
            </Alert>
        {/if}

        <FormGroup>
            <Input
                id="recordingsEncryptionEnable"
                type="switch"
                label="Encrypt new recordings"
                checked={current.enabled}
                disabled={!current.enabled && current.keys.length === 0}
                on:change={e => setEnabled(e.currentTarget as HTMLInputElement)}
            />
        </FormGroup>

        <h4 class="mt-4">Keys</h4>
        <div class="list-group list-group-flush mb-3">
            {#each current.keys as key (key.id)}
                <div
                    class="list-group-item px-0 d-flex align-items-center gap-2"
                >
                    <strong>{key.label}</strong>
                    <code title={key.fingerprint}
                        >{short(key.fingerprint)}</code
                    >
                    <span class="text-muted small">
                        added <RelativeDate date={key.created} />
                    </span>
                    <Button
                        class="ms-auto"
                        color="link px-0"
                        onclick={e => {
                            e.preventDefault()
                            remove(key)
                        }}
                    >
                        Remove
                    </Button>
                </div>
            {:else}
                <div class="text-muted">None yet</div>
            {/each}
        </div>

        {#if adding}
            <form
                class="mb-4"
                onsubmit={e => {
                    e.preventDefault()
                    add()
                }}
            >
                <FormGroup floating label="Key type">
                    <Input type="select" bind:value={kind}>
                        {#each current.kinds as option (option.kind)}
                            <option value={option.kind}>{option.name}</option>
                        {/each}
                    </Input>
                </FormGroup>
                <FormGroup floating label="Label">
                    <Input
                        type="text"
                        required
                        maxlength={64}
                        bind:value={label}
                    />
                </FormGroup>
                <FormGroup>
                    <Input
                        type="textarea"
                        rows={4}
                        autocomplete="off"
                        spellcheck={false}
                        required
                        placeholder="Public key (age1…)"
                        bind:value={publicKey}
                    />
                </FormGroup>
                <div class="d-flex gap-2">
                    <Button type="submit" color="primary">Add</Button>
                    <Button color="secondary" onclick={() => (adding = false)}>
                        Cancel
                    </Button>
                </div>
            </form>
        {:else if current.keys.length < current.maxKeys}
            <Button color="primary" onclick={() => (adding = true)}>
                Add a key
            </Button>
        {/if}
    {/if}
</PermissionGate>
