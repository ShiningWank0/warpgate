<script lang="ts">
    import {
        Alert,
        Button,
        FormGroup,
        Input,
        Label,
    } from '@sveltestrap/sveltestrap'
    import {
        type AgentCredentialModel,
        type AgentModel,
        api,
        type Role,
        type UserRoleAssignmentResponse,
    } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import { stringifyError } from 'common/errors'
    import Loadable from 'common/Loadable.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    import { replace } from 'svelte-spa-router'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()

    let error: string | null = $state(null)
    let agent: AgentModel | undefined = $state()
    setCurrentSidebarSubtitle(() => agent?.username)
    let username = $state('')
    let description = $state('')
    let ipRanges = $state('')

    let allRoles: Role[] = $state([])
    let agentRoles: UserRoleAssignmentResponse[] = $state([])
    let credentials: AgentCredentialModel[] = $state([])

    // 0: the credential does not expire (unless the server requires an
    // expiry: agents.credential_max_lifetime)
    const lifetimes = [
        { label: 'Never', days: 0 },
        { label: '1 day', days: 1 },
        { label: '7 days', days: 7 },
        { label: '30 days', days: 30 },
    ]
    let newLabel = $state('')
    let newLifetimeDays = $state(0)
    let newSourceRanges = $state('')
    let issuedSecret: string | null = $state(null)

    const initPromise = init()

    function splitRanges(text: string): string[] | undefined {
        const ranges = text
            .split(/[\s,]+/)
            .map(r => r.trim())
            .filter(r => r.length > 0)
        return ranges.length ? ranges : undefined
    }

    async function init() {
        try {
            agent = await api.getAgent({ id: params.id })
            username = agent.username
            description = agent.description
            ipRanges = (agent.allowedIpRanges ?? []).join(', ')
            allRoles = await api.getRoles()
            agentRoles = await api.getUserRoles({ id: params.id })
            credentials = await api.getAgentCredentials({ id: params.id })
        } catch (err) {
            error = await stringifyError(err)
            throw err
        }
    }

    async function save() {
        error = null
        try {
            agent = await api.updateAgent({
                id: params.id,
                agentDataRequest: {
                    username,
                    description: description || undefined,
                    allowedIpRanges: splitRanges(ipRanges),
                },
            })
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function remove() {
        if (
            !agent ||
            !confirm(
                `Delete agent "${agent.username}"? Its credentials stop working and its sessions are closed.`,
            )
        ) {
            return
        }
        try {
            await api.deleteAgent({ id: params.id })
            replace('/manage/agents')
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    function hasRole(role: Role): boolean {
        return agentRoles.some(r => r.id === role.id && r.isActive)
    }

    async function toggleRole(role: Role) {
        error = null
        try {
            if (hasRole(role)) {
                await api.deleteUserRole({ id: params.id, roleId: role.id })
            } else if (agentRoles.some(r => r.id === role.id && r.isExpired)) {
                await api.updateUserRole({
                    id: params.id,
                    roleId: role.id,
                    updateUserRoleRequest: { expiresAt: undefined },
                })
            } else {
                await api.addUserRole({ id: params.id, roleId: role.id })
            }
            agentRoles = await api.getUserRoles({ id: params.id })
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function createCredential() {
        error = null
        issuedSecret = null
        try {
            const created = await api.createAgentCredential({
                id: params.id,
                newAgentCredentialRequest: {
                    label: newLabel,
                    expiry: newLifetimeDays
                        ? new Date(
                              Date.now() +
                                  newLifetimeDays * 24 * 60 * 60 * 1000,
                          )
                        : undefined,
                    allowedSourceRanges: splitRanges(newSourceRanges),
                },
            })
            issuedSecret = created.secret
            newLabel = ''
            credentials = await api.getAgentCredentials({ id: params.id })
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    async function revoke(credential: AgentCredentialModel) {
        if (
            !confirm(
                `Revoke credential "${credential.label}"? Anything still using it stops working immediately.`,
            )
        ) {
            return
        }
        error = null
        try {
            await api.revokeAgentCredential({
                id: params.id,
                credentialId: credential.id,
            })
            credentials = await api.getAgentCredentials({ id: params.id })
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

{#if error}
    <Alert color="danger">{error}</Alert>
{/if}

<Loadable promise={initPromise}>
    {#if agent}
        <div class="container-max-md">
            <div class="page-summary-bar">
                <div>
                    <h1>{agent.username}</h1>
                    <div class="text-muted">
                        <span class="badge bg-info">Agent</span>
                        no web sign-in, no admin roles, tickets only
                    </div>
                </div>
            </div>

            <h4 class="mt-4">General</h4>
            <FormGroup floating label="Name">
                <Input bind:value={username} />
            </FormGroup>
            <FormGroup floating label="Description">
                <Input bind:value={description} />
            </FormGroup>
            <FormGroup>
                <Label for="ip-ranges">Allowed source networks</Label>
                <Input
                    id="ip-ranges"
                    bind:value={ipRanges}
                    placeholder="for example 100.64.0.0/10"
                />
                <small class="form-text text-muted">
                    Applies to the agent API and to ticket use. Leave empty for
                    no restriction.
                </small>
            </FormGroup>
            <div class="d-flex gap-2">
                <AsyncButton
                    color="primary"
                    click={save}
                    disabled={!$adminPermissions.usersEdit}
                    >Save</AsyncButton
                >
                <Button
                    color="danger"
                    class="ms-auto"
                    on:click={remove}
                    disabled={!$adminPermissions.usersDelete}
                    >Delete agent</Button
                >
            </div>

            <h4 class="mt-5">Access roles</h4>
            <p class="text-muted">
                The targets of these roles are all the agent may ask for. A
                human approves each request unless the target needs no approval
                and <code>agents.auto_approve</code> is on.
            </p>
            <div class="list-group list-group-flush">
                {#each allRoles as role (role.id)}
                    <label class="list-group-item d-flex gap-3">
                        <Input
                            type="switch"
                            checked={hasRole(role)}
                            disabled={!$adminPermissions.accessRolesAssign}
                            on:change={() => toggleRole(role)}
                        />
                        <span>{role.name}</span>
                    </label>
                {/each}
            </div>

            <h4 class="mt-5">Credentials</h4>
            {#if issuedSecret}
                <Alert color="warning">
                    <p>
                        Copy this credential now. It is shown only once and
                        cannot be recovered.
                    </p>
                    <code class="d-block user-select-all text-break"
                        >{issuedSecret}</code
                    >
                </Alert>
            {/if}
            <table class="table">
                <thead>
                    <tr>
                        <th>Label</th>
                        <th>Expires</th>
                        <th>Last used</th>
                        <th>Sources</th>
                        <th></th>
                    </tr>
                </thead>
                <tbody>
                    {#each credentials as credential (credential.id)}
                        <tr class:text-muted={credential.expired}>
                            <td>{credential.label}</td>
                            <td>
                                {#if credential.expiry}
                                    {#if credential.expired}
                                        expired
                                    {/if}
                                    <RelativeDate date={credential.expiry} />
                                {:else}
                                    never
                                {/if}
                            </td>
                            <td>
                                {#if credential.lastUsedAt}
                                    <RelativeDate
                                        date={credential.lastUsedAt}
                                    />
                                    <small class="d-block"
                                        >{credential.lastUsedIp}</small
                                    >
                                {:else}
                                    never
                                {/if}
                            </td>
                            <td>
                                {credential.allowedSourceRanges?.join(', ') ??
                                    'any'}
                            </td>
                            <td>
                                <Button
                                    size="sm"
                                    color="danger"
                                    on:click={() => revoke(credential)}
                                    disabled={!$adminPermissions.usersEdit}
                                    >Revoke</Button
                                >
                            </td>
                        </tr>
                    {/each}
                </tbody>
            </table>

            {#if $adminPermissions.usersEdit}
                <h5>New credential</h5>
                <p class="text-muted">
                    At most two usable credentials at a time, so you can rotate:
                    create the new one, switch the agent, revoke the old one.
                </p>
                <FormGroup floating label="Label">
                    <Input bind:value={newLabel} />
                </FormGroup>
                <FormGroup>
                    <Label for="lifetime">Expires after</Label>
                    <Input
                        id="lifetime"
                        type="select"
                        bind:value={newLifetimeDays}
                    >
                        {#each lifetimes as lifetime (lifetime.days)}
                            <option value={lifetime.days}>
                                {lifetime.label}
                            </option>
                        {/each}
                    </Input>
                </FormGroup>
                <FormGroup>
                    <Label for="sources"
                        >Source networks for this credential</Label
                    >
                    <Input
                        id="sources"
                        bind:value={newSourceRanges}
                        placeholder="for example 100.64.0.0/10"
                    />
                </FormGroup>
                <AsyncButton
                    color="primary"
                    click={createCredential}
                    disabled={!newLabel}
                    >Create credential</AsyncButton
                >
            {/if}
        </div>
    {/if}
</Loadable>
