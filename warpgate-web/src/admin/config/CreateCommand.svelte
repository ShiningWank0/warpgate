<script lang="ts">
    import { Alert, Form } from '@sveltestrap/sveltestrap'
    import { api, type RegisteredCommandData } from 'admin/lib/api'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import { replace } from 'svelte-spa-router'
    import CommandFields from './CommandFields.svelte'

    let error: string | null = $state(null)
    let command: RegisteredCommandData = $state({
        name: '',
        description: '',
        program: '',
        args: '',
        params: '',
    })

    async function create() {
        try {
            const created = await api.createRegisteredCommand({
                registeredCommandData: command,
            })
            replace(`/manage/commands/${created.id}`)
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

<div class="container-max-md">
    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    <div class="page-summary-bar">
        <h1>add a command</h1>
    </div>

    <div class="narrow-page">
        <Form>
            <CommandFields bind:command />

            <AsyncButton color="primary" click={create}>
                Create command
            </AsyncButton>
        </Form>
    </div>
</div>
