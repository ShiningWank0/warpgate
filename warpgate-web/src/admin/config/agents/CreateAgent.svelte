<script lang="ts">
    import { Alert, Form, FormGroup } from '@sveltestrap/sveltestrap'
    import { api } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import { replace } from 'svelte-spa-router'

    let error: string | null = $state(null)
    let username = $state('agent-')
    let description = $state('')

    async function create() {
        try {
            const agent = await api.createAgent({
                agentDataRequest: {
                    username,
                    description: description || undefined,
                },
            })
            replace(`/manage/agents/${agent.id}`)
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

<PermissionGate
    perm="usersCreate"
    message="You have no permission to create agents."
>
    <div class="container-max-md">
        {#if error}
            <Alert color="danger">{error}</Alert>
        {/if}

        <div class="page-summary-bar">
            <h1>add an agent</h1>
        </div>

        <div class="narrow-page">
            <Form>
                <FormGroup floating label="Name">
                    <input class="form-control" required bind:value={username}>
                </FormGroup>
                <small class="form-text text-muted d-block mb-3">
                    <code>agent-</code> followed by lowercase letters, digits
                    and hyphens.
                </small>
                <FormGroup floating label="Description">
                    <input class="form-control" bind:value={description}>
                </FormGroup>

                <AsyncButton
                    color="primary"
                    click={create}
                    disabled={!$adminPermissions.usersCreate}
                >
                    Create agent
                </AsyncButton>
            </Form>
        </div>
    </div>
</PermissionGate>
