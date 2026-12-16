<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import {
        api,
        type CommandDefinition,
        type CommandImportPreview,
        type CommandImportResult,
    } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { errorStatus, stringifyError } from 'common/errors'

    // As the server takes it
    const MAX_FILE_BYTES = 1024 * 1024

    const FIELDS: { key: keyof CommandDefinition; label: string }[] = [
        { key: 'description', label: 'Description' },
        { key: 'program', label: 'Program' },
        { key: 'args', label: 'Arguments' },
        { key: 'params', label: 'Parameters' },
    ]

    let fileName: string | undefined = $state()
    let text: string | undefined = $state()
    let preview: CommandImportPreview | undefined = $state()
    let result: CommandImportResult | undefined = $state()
    let stale = $state(false)
    let error: string | undefined = $state()

    const canImport = $derived(
        !!preview &&
            !result &&
            !stale &&
            !preview.refused.length &&
            preview.added.length + preview.changed.length > 0,
    )

    async function choose(file: File) {
        fileName = file.name
        text = undefined
        preview = undefined
        result = undefined
        stale = false
        error = undefined
        if (file.size > MAX_FILE_BYTES) {
            error = __t('The file is larger than 1 MiB')
            return
        }
        try {
            const content = await file.text()
            preview = await api.previewRegisteredCommandImport({
                commandImportRequest: { file: content },
            })
            text = content
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function apply() {
        if (!preview || text === undefined) {
            return
        }
        error = undefined
        try {
            result = await api.importRegisteredCommands({
                commandImportApplyRequest: {
                    file: text,
                    digest: preview.digest,
                },
            })
        } catch (err) {
            if (errorStatus(err) === 409) {
                stale = true
            } else {
                error = await stringifyError(err)
            }
        }
    }
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>import commands</h1>
    </div>

    <PermissionGate
        perm="accessRolesEdit"
        message="You have no permission to edit roles."
    >
        <div class="narrow-page">
            <div class="d-flex align-items-center gap-3 mb-3">
                <div class="text-muted me-auto text-truncate">
                    {fileName ?? 'No file selected'}
                </div>
                <input
                    id="importCommandsFile"
                    type="file"
                    class="d-none"
                    accept=".json,application/json"
                    onchange={e => {
                        const file = e.currentTarget.files?.[0]
                        // Lets the same file be picked again after it was edited
                        e.currentTarget.value = ''
                        if (file) {
                            choose(file)
                        }
                    }}
                >
                <label class="btn btn-secondary" for="importCommandsFile">
                    Choose a file
                </label>
            </div>

            {#if error}
                <Alert color="danger">{error}</Alert>
            {/if}
            {#if stale}
                <Alert color="warning">
                    The commands changed since the preview. Choose the file
                    again.
                </Alert>
            {/if}
            {#if result}
                <Alert color="success">
                    Imported: {result.created} created, {result.updated} updated
                </Alert>
            {/if}

            {#if preview}
                <div>
                    {preview.added.length}
                    new, {preview.changed.length} changed,
                    {preview.unchanged.length}
                    unchanged,
                    {preview.refused.length}
                    refused
                </div>

                {#if preview.refused.length}
                    <h4 class="mt-4">Refused</h4>
                    <div class="list-group list-group-flush mb-3">
                        {#each preview.refused as refusal, i (i)}
                            <div class="list-group-item">
                                <strong>{refusal.name}</strong>
                                <small class="d-block text-danger"
                                    >{refusal.reason}</small
                                >
                            </div>
                        {/each}
                    </div>
                {/if}

                {#if preview.changed.length}
                    <h4 class="mt-4">Changed</h4>
                    <div class="list-group list-group-flush mb-3">
                        {#each preview.changed as change (change.current.name)}
                            <div class="list-group-item">
                                <strong>{change.current.name}</strong>
                                {#each FIELDS as field (field.key)}
                                    {#if change.current[field.key] !==
                                        change.wanted[field.key]}
                                        <div class="small text-break">
                                            <span class="text-muted"
                                                >{field.label}:</span
                                            >
                                            <code
                                                >{JSON.stringify(
                                                    change.current[field.key],
                                                )}</code
                                            >
                                            →
                                            <code
                                                >{JSON.stringify(
                                                    change.wanted[field.key],
                                                )}</code
                                            >
                                        </div>
                                    {/if}
                                {/each}
                            </div>
                        {/each}
                    </div>
                {/if}

                {#if preview.added.length}
                    <h4 class="mt-4">New</h4>
                    <div class="list-group list-group-flush mb-3">
                        {#each preview.added as command (command.name)}
                            <div class="list-group-item">
                                <strong>{command.name}</strong>
                                {#if command.description}
                                    <small class="d-block text-muted"
                                        >{command.description}</small
                                    >
                                {/if}
                            </div>
                        {/each}
                    </div>
                {/if}
            {/if}

            <AsyncButton
                color="primary"
                class="mt-3"
                disabled={!canImport}
                click={apply}
            >
                Import
            </AsyncButton>
        </div>
    </PermissionGate>
</div>
