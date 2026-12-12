<script lang="ts">
    import { Alert, Badge, Button, Tooltip } from '@sveltestrap/sveltestrap'
    import {
        api,
        type SSHClientKey,
        type SSHClientKeyKind,
        type SSHKnownHost,
        type Target,
    } from 'admin/lib/api'
    import ManagedObjectStatus from 'admin/lib/ManagedObjectStatus.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import CopyableTextArea from 'common/CopyableTextArea.svelte'
    import CopyButton from 'common/CopyButton.svelte'
    import { stringifyError } from 'common/errors'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import { isSecretRef } from 'common/SecretRefInput.svelte'
    import ClientKeyModal from './ClientKeyModal.svelte'
    import GenerateClientKeyModal from './GenerateClientKeyModal.svelte'
    import ReplaceKeyFlow from './ReplaceKeyFlow.svelte'
    import { type KeyEntry, keyEntries, SHARED_ENTRY_ID } from './sshKeyEntries'

    let error: string | undefined = $state()
    let knownHosts: SSHKnownHost[] | undefined = $state()
    let clientKeys: SSHClientKey[] | undefined = $state()
    let targets: Target[] = $state([])
    let keyModalOpen = $state(false)
    let editingKey: SSHClientKey | undefined = $state()
    let generateModalOpen = $state(false)
    let selectedId = $state(SHARED_ENTRY_ID)

    let entries = $derived(clientKeys ? keyEntries(clientKeys, targets) : [])
    let selected = $derived(
        entries.find(e => e.id === selectedId) ?? entries[0],
    )
    let canMakeTargetKeys = $derived(
        $adminPermissions.sshKeysCreate && $adminPermissions.targetsEdit,
    )

    async function load() {
        ;[clientKeys, targets] = await Promise.all([
            api.getSshOwnKeys(),
            api.getTargets({}),
        ])
        if ($adminPermissions.configEdit) {
            knownHosts = await api.getSshKnownHosts()
        }
    }

    load().catch(async e => {
        error = await stringifyError(e)
    })

    async function run(action: () => Promise<unknown>) {
        error = undefined
        try {
            await action()
            await load()
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    function openImportKey() {
        editingKey = undefined
        keyModalOpen = true
    }

    function openEditKey(key: SSHClientKey) {
        editingKey = key
        keyModalOpen = true
    }

    function saveKey(label: string, secretKey: string, isDefault: boolean) {
        const key = editingKey
        run(async () => {
            if (key) {
                await api.updateSshOwnKey({
                    id: key.id,
                    updateSSHClientKeyRequest: { label, isDefault },
                })
                return
            }
            if (isSecretRef(secretKey)) {
                const created = await api.importSshOwnKeyReference({
                    importSshClientKeyReferenceRequest: {
                        label,
                        reference: secretKey,
                        isDefault,
                    },
                })
                selectedId = isDefault ? SHARED_ENTRY_ID : `key-${created.id}`
                return
            }
            const created = await api.importSshOwnKey({
                importSshClientKeyRequest: { label, secretKey, isDefault },
            })
            selectedId = isDefault ? SHARED_ENTRY_ID : `key-${created.id}`
        })
    }

    function generateKey(label: string, kind: SSHClientKeyKind) {
        run(async () => {
            const created = await api.generateSshOwnKey({
                generateSSHClientKeyRequest: { label, kind },
            })
            selectedId = `key-${created.id}`
        })
    }

    async function createTargetKey(target: Target) {
        await run(async () => {
            await api.createTargetSshOwnKey({ id: target.id })
            selectedId = `target-${target.id}`
        })
    }

    async function deleteKey(key: SSHClientKey) {
        if (!confirm(`Delete key ${key.label}?`)) {
            return
        }
        await run(async () => {
            await api.deleteSshOwnKey(key)
            selectedId = SHARED_ENTRY_ID
        })
    }

    async function deleteHost(host: SSHKnownHost) {
        await run(() => api.deleteSshKnownHost(host))
    }

    // Fork: the replacement flow open for this target ID
    let replacing: string | undefined = $state()
    let testResult:
        | { entryId: string; accepted: boolean; reason?: string }
        | undefined = $state()

    function keyLocationOf(target: Target): string | undefined {
        return target.options.kind === 'Ssh' &&
            target.options.auth.kind === 'PublicKey'
            ? target.options.auth.keyLocation || undefined
            : undefined
    }

    function startReplacing(target: Target) {
        testResult = undefined
        replacing = target.id
    }

    async function finishReplacing() {
        replacing = undefined
        await run(async () => {})
    }

    async function testKey(target: Target, key: SSHClientKey) {
        error = undefined
        testResult = undefined
        try {
            const result = await api.testSshClientKey({
                testSSHClientKeyRequest: { targetId: target.id, keyId: key.id },
            })
            testResult = { entryId: `target-${target.id}`, ...result }
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    function entryName(entry: KeyEntry): string {
        switch (entry.kind) {
            case 'shared':
                return ''
            case 'target':
                return entry.target.name
            case 'unused':
                return entry.key.label
        }
    }
</script>

<div class="page-summary-bar">
    <h1>SSH keys</h1>
    <div class="d-flex gap-2 ms-auto">
        {#if $adminPermissions.sshKeysCreate}
            <Button color="primary" onclick={() => (generateModalOpen = true)}>
                Generate
            </Button>
            <Button color="secondary" onclick={openImportKey}> Import </Button>
        {/if}
    </div>
</div>

{#if error}
    <Alert color="danger">{error}</Alert>
{/if}

{#snippet keyDetails(key: SSHClientKey)}
    <div class="d-flex align-items-center flex-wrap gap-2 mb-2">
        <strong>{key.label}</strong>
        <span class="text-muted">{key.kind}</span>
        {#if key.isDefault}
            <Badge color="primary">Shared</Badge>
        {/if}
        {#if key.secretBackend}
            <Tooltip target="keyRow-{key.id}">
                Private key will be loaded from the secret backend on use
            </Tooltip>
            <Badge color="info" id="keyRow-{key.id}">
                {key.secretBackend}
            </Badge>
        {/if}
        <ManagedObjectStatus
            class="ms-auto"
            provider={key.provider}
            release={async () => {
                await api.releaseSshOwnKey(key)
                await load()
            }}
        />
        {#if !key.provider}
            {#if $adminPermissions.sshKeysEdit}
                <Button
                    class="ms-auto"
                    color="link px-0"
                    onclick={e => {
                        e.preventDefault()
                        openEditKey(key)
                    }}
                >
                    Edit
                </Button>
            {/if}
            {#if $adminPermissions.sshKeysDelete}
                <Button
                    class={$adminPermissions.sshKeysEdit ? 'ms-3' : 'ms-auto'}
                    color="link px-0"
                    onclick={e => {
                        e.preventDefault()
                        deleteKey(key)
                    }}
                >
                    Delete
                </Button>
            {/if}
        {/if}
    </div>
    <CopyableTextArea label="Public key" value={key.publicKey} />
    <CopyButton
        class="d-inline-flex align-items-center mb-3"
        color="secondary"
        outline
        text={key.publicKey}
        label="Copy public key"
    />
{/snippet}

{#if clientKeys}
    <OnboardingHint>
        These are Warpgate's internal SSH private keys that it uses to connect
        to SSH targets. You can import your existing private keys if needed.
    </OnboardingHint>

    <div class="row g-4 mb-5">
        <div class="col-md-4">
            <div class="list-group" data-testid="key-entries">
                {#each entries as entry, i (entry.id)}
                    {#if entry.kind === 'unused' &&
                        entries[i - 1]?.kind !== 'unused'}
                        <div class="list-group-item text-muted small">
                            Unused
                        </div>
                    {/if}
                    <button
                        type="button"
                        class="list-group-item list-group-item-action text-break"
                        class:active={selected?.id === entry.id}
                        onclick={() => (selectedId = entry.id)}
                    >
                        {#if entry.kind === 'shared'}
                            Shared
                        {:else}
                            {entryName(entry)}
                        {/if}
                    </button>
                {/each}
            </div>
        </div>

        <div class="col-md-8" data-testid="key-entry-details">
            {#if selected?.kind === 'shared'}
                <h4>Shared</h4>
                <p class="text-muted">
                    Offered to every target that has no key of its own. Add one
                    of them to the target's authorized_keys file.
                </p>
                {#each selected.keys as key (key.id)}
                    {@render keyDetails(key)}
                {/each}

                {#if selected.targets.length}
                    <h5 class="mt-4">Targets that use these keys</h5>
                    <div class="list-group list-group-flush">
                        {#each selected.targets as target (target.id)}
                            <div
                                class="list-group-item px-0 d-flex align-items-center flex-wrap gap-2"
                            >
                                <a href="#/manage/targets/{target.id}">
                                    {target.name}
                                </a>
                                {#if canMakeTargetKeys && !target.provider}
                                    <AsyncButton
                                        class="ms-auto"
                                        color="secondary"
                                        outline
                                        type="button"
                                        click={() => createTargetKey(target)}
                                    >
                                        Create a key for this target
                                    </AsyncButton>
                                {/if}
                            </div>
                        {/each}
                    </div>
                {/if}
            {:else if selected?.kind === 'target'}
                <h4>{selected.target.name}</h4>
                <p>
                    <a href="#/manage/targets/{selected.target.id}">
                        Open target settings
                    </a>
                </p>
                {#if selected.alsoUsedBy.length}
                    <Alert color="info">
                        This key is also used by:
                        {selected.alsoUsedBy.map(t => t.name).join(', ')}
                    </Alert>
                {/if}
                <p>Add this public key to the target's authorized_keys file.</p>
                {#if keyLocationOf(selected.target)}
                    <p class="text-break" data-testid="key-location">
                        Public key location:
                        <code>{keyLocationOf(selected.target)}</code>
                    </p>
                {/if}
                {#if replacing === selected.target.id}
                    <ReplaceKeyFlow
                        target={selected.target}
                        currentKey={selected.key}
                        keyLocation={keyLocationOf(selected.target)}
                        done={finishReplacing}
                    />
                {:else}
                    <div class="d-flex flex-wrap gap-2 mb-3">
                        {#if canMakeTargetKeys && !selected.target.provider}
                            <Button
                                color="secondary"
                                outline
                                on:click={() =>
                                    selected?.kind === 'target' &&
                                    startReplacing(selected.target)}
                            >
                                Replace key
                            </Button>
                        {/if}
                        {#if $adminPermissions.targetsEdit}
                            <AsyncButton
                                color="secondary"
                                outline
                                type="button"
                                click={() =>
                                    selected?.kind === 'target' &&
                                    testKey(selected.target, selected.key)}
                            >
                                Test connection
                            </AsyncButton>
                        {/if}
                    </div>
                    {#if testResult && testResult.entryId === selected.id}
                        <Alert
                            color={testResult.accepted ? 'success' : 'danger'}
                        >
                            {#if testResult.accepted}
                                The target accepted this key.
                            {:else}
                                The target did not accept this key:
                                {testResult.reason}
                            {/if}
                        </Alert>
                    {/if}
                    <!-- Hidden while replacing: the flow shows the keys -->
                    {@render keyDetails(selected.key)}
                {/if}
            {:else if selected?.kind === 'unused'}
                <h4>{selected.key.label}</h4>
                <p class="text-muted">No target uses this key.</p>
                {@render keyDetails(selected.key)}
            {/if}
        </div>
    </div>
{/if}

{#if keyModalOpen}
    <ClientKeyModal
        bind:isOpen={keyModalOpen}
        instance={editingKey}
        save={saveKey}
    />
{/if}

{#if generateModalOpen}
    <GenerateClientKeyModal
        bind:isOpen={generateModalOpen}
        save={generateKey}
    />
{/if}

{#if knownHosts}
    {#if knownHosts.length}
        <h2>Known hosts: {knownHosts.length}</h2>
    {:else}
        <h2>No known hosts</h2>
    {/if}
    <div class="list-group list-group-flush">
        {#each knownHosts as host (host.id)}
            <div class="list-group-item">
                <div class="d-flex">
                    <strong> {host.host}:{host.port} </strong>

                    <Button
                        class="ms-auto"
                        color="link px-0"
                        onclick={e => {
                            e.preventDefault()
                            deleteHost(host)
                        }}
                        disabled={!$adminPermissions.configEdit}
                    >
                        Delete
                    </Button>
                </div>
                <pre>{host.keyType} {host.keyBase64}</pre>
            </div>
        {/each}
    </div>
{/if}

<style lang="scss">
    pre {
        word-break: break-word;
        white-space: normal;
    }
</style>
