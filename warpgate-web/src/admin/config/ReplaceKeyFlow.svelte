<script lang="ts">
    // Fork: semi-automatic replacement of a target's own SSH key. A new key
    // is made first; the target keeps its old key until the new one has been
    // added on the target by hand and a test with it succeeds.
    import { Alert, Button } from '@sveltestrap/sveltestrap'
    import {
        api,
        PreviousKeyOutcome,
        type SSHClientKey,
        type SwitchedTargetSSHKey,
        type Target,
    } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import CopyableTextArea from 'common/CopyableTextArea.svelte'
    import CopyButton from 'common/CopyButton.svelte'
    import { stringifyError } from 'common/errors'

    interface Props {
        target: Target
        currentKey: SSHClientKey
        keyLocation: string | undefined
        // Called when the flow ends: switched, cancelled or closed
        done: () => void
    }

    let { target, currentKey, keyLocation, done }: Props = $props()

    // Switching may delete the old key
    let canSwitch = $derived(
        $adminPermissions.sshKeysEdit && $adminPermissions.sshKeysDelete,
    )
    let newKey: SSHClientKey | undefined = $state()
    let error: string | undefined = $state()
    let test: { accepted: boolean; reason?: string } | undefined = $state()
    let switched: SwitchedTargetSSHKey | undefined = $state()

    async function start() {
        try {
            newKey = await api.createTargetSshReplacementKey({ id: target.id })
        } catch (e) {
            error = await stringifyError(e)
        }
    }
    start()

    async function testNewKey() {
        if (!newKey) {
            return
        }
        error = undefined
        test = undefined
        try {
            test = await api.testSshClientKey({
                testSSHClientKeyRequest: {
                    targetId: target.id,
                    keyId: newKey.id,
                },
            })
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function switchKey() {
        if (!newKey || !test?.accepted) {
            return
        }
        error = undefined
        try {
            switched = await api.switchTargetSshOwnKey({
                id: target.id,
                switchTargetSSHKeyRequest: {
                    keyId: newKey.id,
                    previousKeyId: currentKey.id,
                },
            })
        } catch (e) {
            error = await stringifyError(e)
        }
    }

    async function cancel() {
        error = undefined
        try {
            if (newKey) {
                await api.deleteSshOwnKey({ id: newKey.id })
            }
            done()
        } catch (e) {
            error = await stringifyError(e)
        }
    }
</script>

<div class="replace-key card card-body mb-3" data-testid="replace-key">
    <h5>Replace key</h5>

    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    {#if switched}
        <Alert color="success">The target now uses the new key.</Alert>
        {#if switched.previousKey === PreviousKeyOutcome.Deleted}
            <p>The old key was deleted from Warpgate.</p>
        {:else if switched.previousKey === PreviousKeyOutcome.KeptShared}
            <p>
                The old key is a shared key, so it stays in Warpgate for the
                other targets.
            </p>
        {:else if switched.previousKey ===
            PreviousKeyOutcome.KeptUsedByOtherTargets}
            <p>
                The old key stays in Warpgate because other targets still use
                it: {switched.stillUsedBy.join(', ')}
            </p>
        {:else if switched.previousKey === PreviousKeyOutcome.KeptManaged}
            <p>
                The old key is managed by a provider, so it stays in Warpgate.
            </p>
        {/if}
        {#if switched.previousPublicKey}
            <p>
                <strong>
                    Now remove the old public key from this target.
                </strong>
            </p>
            {#if keyLocation}
                <p class="text-break">
                    Public key location:
                    <code>{keyLocation}</code>
                </p>
            {/if}
            <CopyableTextArea
                label="Old public key"
                value={switched.previousPublicKey}
            />
        {/if}
        <div>
            <Button color="primary" on:click={done}>Done</Button>
        </div>
    {:else if newKey}
        <ol class="mb-3">
            <li>A new key was made. The target still uses the old key.</li>
            <li>
                Add the new public key on the target by hand, next to the old
                one.
                {#if keyLocation}
                    <span class="text-break">
                        Public key location:
                        <code>{keyLocation}</code>
                    </span>
                {:else}
                    No public key location is recorded for this target.
                {/if}
            </li>
            <li>Test the connection with the new key.</li>
            <li>After a successful test, switch the target to the new key.</li>
        </ol>

        <CopyableTextArea label="New public key" value={newKey.publicKey} />
        <div class="d-flex flex-wrap gap-2 mb-3">
            <CopyButton
                class="d-inline-flex align-items-center"
                color="secondary"
                outline
                text={newKey.publicKey}
                label="Copy public key"
            />
            <AsyncButton
                color="secondary"
                outline
                type="button"
                click={testNewKey}
            >
                Test connection
            </AsyncButton>
        </div>

        {#if test?.accepted}
            <Alert color="success">The target accepted the new key.</Alert>
        {:else if test}
            <Alert color="danger">
                The target did not accept the new key: {test.reason ?? ''}
            </Alert>
        {/if}

        <div class="d-flex flex-wrap gap-2">
            <AsyncButton
                color="primary"
                type="button"
                disabled={!test?.accepted || !canSwitch}
                click={switchKey}
            >
                Switch to the new key
            </AsyncButton>
            <AsyncButton color="secondary" type="button" click={cancel}>
                Cancel
            </AsyncButton>
        </div>
        {#if !canSwitch}
            <small class="text-muted d-block mt-2">
                Switching needs the permissions to edit and delete SSH keys.
            </small>
        {/if}
        {#if !test?.accepted}
            <small class="text-muted d-block mt-2">
                Cancelling deletes the new key. The target keeps its old key.
            </small>
        {/if}
    {:else if error}
        <div>
            <Button color="secondary" on:click={done}>Close</Button>
        </div>
    {/if}
</div>
