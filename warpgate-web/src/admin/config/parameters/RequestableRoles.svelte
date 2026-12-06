<script lang="ts">
    // Which roles users and agents may request, by whom and for how long.
    // Each role is saved on its own, apart from the parameters form.
    import { Alert, Input } from '@sveltestrap/sveltestrap'
    import { api, type Role } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import DurationInput from 'common/DurationInput.svelte'
    import { stringifyError } from 'common/errors'

    type Row = {
        role: Role
        requestable: boolean
        maxDurationSeconds: number | undefined
        requestableByRoleId: string
    }

    let rows: Row[] = $state([])
    let error: string | undefined = $state()
    let canChange = $derived($adminPermissions.accessRolesAssign)

    async function load() {
        try {
            const [roles, requestable] = await Promise.all([
                api.getRoles(),
                api.getRequestableRoles(),
            ])
            rows = roles.map(role => {
                const setting = requestable.find(r => r.roleId === role.id)
                return {
                    role,
                    requestable: !!setting,
                    maxDurationSeconds: setting?.maxDurationSeconds,
                    requestableByRoleId: setting?.requestableByRoleId ?? '',
                }
            })
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function save(row: Row) {
        error = undefined
        try {
            await api.updateRoleRequestSettings({
                id: row.role.id,
                roleRequestSettings: {
                    requestable: row.requestable,
                    maxDurationSeconds: row.maxDurationSeconds,
                    requestableByRoleId: row.requestableByRoleId || undefined,
                },
            })
        } catch (err) {
            error = await stringifyError(err)
            throw err
        }
    }

    void load()
</script>

{#if error}
    <Alert color="danger">{error}</Alert>
{/if}

<div class="list-group list-group-flush mb-3">
    {#each rows as row (row.role.id)}
        <div class="list-group-item d-flex flex-wrap align-items-center gap-3">
            <label
                for="requestable-{row.role.id}"
                class="d-flex align-items-center me-auto"
            >
                <Input
                    id="requestable-{row.role.id}"
                    class="mb-0 me-2"
                    type="switch"
                    disabled={!canChange}
                    bind:checked={row.requestable}
                />
                <strong>{row.role.name}</strong>
            </label>
            {#if row.requestable}
                <DurationInput
                    class="mb-0"
                    label="Max duration (blank = global maximum)"
                    seconds={row.maxDurationSeconds}
                    onChange={v => {
                        row.maxDurationSeconds = v
                    }}
                />
                <select
                    class="form-select w-auto"
                    aria-label="Who may request it"
                    disabled={!canChange}
                    bind:value={row.requestableByRoleId}
                >
                    <option value="">Anyone</option>
                    {#each rows.filter(
                        r => r.role.id !== row.role.id,
                    ) as other (other.role.id)}
                        <option value={other.role.id}>
                            Holders of {other.role.name}
                        </option>
                    {/each}
                </select>
            {/if}
            {#if canChange}
                <AsyncButton
                    color="secondary"
                    type="button"
                    click={() => save(row)}
                >
                    Save
                </AsyncButton>
            {/if}
        </div>
    {:else}
        <div class="list-group-item text-muted">No roles</div>
    {/each}
</div>
