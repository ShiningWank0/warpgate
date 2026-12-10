<script lang="ts">
    import { faTicket } from '@fortawesome/free-solid-svg-icons'
    import {
        Alert,
        Button,
        FormGroup,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import AsyncButton from 'common/AsyncButton.svelte'
    import {
        formatDurationAsHumantime,
        parseHumantimeDuration,
    } from 'common/duration'
    import EmptyState from 'common/EmptyState.svelte'
    import { stringifyError } from 'common/errors'
    import { routeQueryParams } from 'common/helpers'
    import Loadable from 'common/Loadable.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { statusColor, statusIcon } from 'common/ticketRequestStatus'
    import {
        api,
        type MyTicketModel,
        TicketRequestDeniedVia,
        type TicketRequestModel,
        type TicketRequestRole,
        TicketRequestStatus,
    } from 'gateway/lib/api'
    import { serverInfo } from 'gateway/lib/store'
    import { onMount } from 'svelte'
    import Fa from 'svelte-fa'

    // Matches the server-side limit in warpgate-core/src/ticket_requests.rs
    const DESCRIPTION_MAX_LENGTH = 2000

    // Prefill from #/ticket-requests?role=x&description=y&duration=8h
    // `role` is what makes such a link meaningful; the other params are only
    // honoured alongside it, so a link can't open a plausible-looking prefilled
    // request for whichever role happens to be first in the dropdown.
    const urlParams = routeQueryParams()
    const paramRole = urlParams.get('role')
    const paramDescription = paramRole ? urlParams.get('description') : null
    const paramDuration = paramRole ? urlParams.get('duration') : null

    let error: string | undefined = $state()
    let success: string | undefined = $state()
    let requests: TicketRequestModel[] | undefined = $state()
    let tickets: MyTicketModel[] | undefined = $state()
    let requestableRoles: TicketRequestRole[] | undefined = $state()
    let showForm = $state(!!paramRole)
    let showAllRequests = $state(false)
    let now = $state(Date.now())

    onMount(() => {
        const interval = setInterval(() => {
            now = Date.now()
        }, 1000)
        return () => clearInterval(interval)
    })

    const REQUEST_PAGE_SIZE = 25
    let visibleRequests = $derived.by(() => {
        if (!requests) {
            return []
        }
        if (showAllRequests) {
            return requests
        }
        return requests.slice(0, REQUEST_PAGE_SIZE)
    })

    let selectedRole = $state(paramRole ?? '')
    let description = $state(
        [...(paramDescription ?? '')].slice(0, DESCRIPTION_MAX_LENGTH).join(''),
    )
    let descriptionTouched = $state(false)
    // Used when the administrator configured no default
    const FALLBACK_DURATION_SECONDS = 8 * 3600
    let durationText = $state(
        paramDuration || formatDurationAsHumantime(FALLBACK_DURATION_SECONDS),
    )
    let durationTouched = $state(!!paramDuration)

    // Already the smaller of the role's and the global maximum
    let maxDurationSeconds = $derived(
        requestableRoles?.find(role => role.name === selectedRole)
            ?.maxDurationSeconds,
    )

    // Capped as the server caps a request without a duration
    // (default_duration in warpgate-common/src/ticket_request_policy.rs)
    let defaultDurationSeconds = $derived.by(() => {
        const configured = $serverInfo?.ticketDefaultDurationSeconds
        const duration = configured
            ? Math.max(configured, 60)
            : FALLBACK_DURATION_SECONDS
        return maxDurationSeconds
            ? Math.min(duration, maxDurationSeconds)
            : duration
    })

    $effect(() => {
        if (durationTouched) {
            return
        }
        durationText = formatDurationAsHumantime(defaultDurationSeconds)
    })

    let unavailableRole = $derived.by(() => {
        if (!selectedRole || !requestableRoles) {
            return undefined
        }
        return requestableRoles.some(r => r.name === selectedRole)
            ? undefined
            : selectedRole
    })

    let durationSeconds = $derived(parseHumantimeDuration(durationText))

    let durationError = $derived.by(() => {
        if (durationText.trim() && !durationSeconds) {
            return 'Invalid duration. Examples: 30m, 8h, 1d, 2h30m'
        }
        if (!durationSeconds || !maxDurationSeconds) {
            return undefined
        }
        if (durationSeconds > maxDurationSeconds) {
            return `Maximum duration: ${formatDurationAsHumantime(maxDurationSeconds)}`
        }
        return undefined
    })

    let descriptionRequired = $derived(
        $serverInfo?.ticketRequireDescription ?? false,
    )
    let descriptionMissing = $derived(
        descriptionRequired && !description.trim(),
    )

    let formInvalid = $derived(
        !!durationError || descriptionMissing || !!unavailableRole,
    )

    async function load() {
        const [r, t, roles] = await Promise.all([
            api.getMyTicketRequests(),
            api.getMyTickets(),
            // 403 when ticket requests are switched off: nothing to request
            api.getTicketRequestRoles().catch(() => []),
        ])
        requests = r
        tickets = t
        requestableRoles = roles
        // Never override an explicit selection
        if (requestableRoles[0] && !selectedRole) {
            selectedRole = requestableRoles[0].name
        }
    }

    const initPromise = load()

    async function createRequest() {
        if (formInvalid) {
            return
        }
        error = undefined
        success = undefined
        try {
            await api.createTicketRequest({
                createTicketRequestBody: {
                    roleName: selectedRole,
                    durationSeconds: durationSeconds || undefined,
                    description: description || undefined,
                },
            })
            success = 'Request submitted and is pending admin approval'
            showForm = false
            description = ''
            descriptionTouched = false
            await load()
        } catch (err) {
            error = await stringifyError(err)
            throw err
        }
    }

    function openRequestForm() {
        showForm = true
        error = undefined
        descriptionTouched = false
    }

    async function deleteTicket(ticket: MyTicketModel) {
        try {
            await api.deleteMyTicket({ id: ticket.id })
            await load()
        } catch (err) {
            error = await stringifyError(err)
        }
    }
</script>

<div class="page-summary-bar">
    <h1>Ticket requests</h1>
    <button
        type="button"
        class="btn btn-primary ms-auto"
        onclick={openRequestForm}
    >
        Request a role
    </button>
</div>

{#if error}
    <Alert color="danger">{error}</Alert>
{/if}

{#if success}
    <Alert color="success" fade={false}>
        {success}
    </Alert>
{/if}

<Loadable promise={initPromise}>
    <Modal isOpen={showForm} toggle={() => (showForm = false)}>
        <ModalBody>
            <h4 class="mb-3">Request a role</h4>

            {#if requestableRoles?.length}
                {#if unavailableRole}
                    <Alert color="warning" fade={false}>
                        <strong>{unavailableRole}</strong>
                        cannot be requested. Select a role below.
                    </Alert>
                {/if}

                <form onsubmit={e => e.preventDefault()}>
                    <FormGroup floating label="Role">
                        <select
                            bind:value={selectedRole}
                            class="form-control"
                            required
                        >
                            {#each requestableRoles as role (role.name)}
                                <option value={role.name}>
                                    {role.name}
                                </option>
                            {/each}
                        </select>
                    </FormGroup>

                    <FormGroup
                        floating
                        label={descriptionRequired
                            ? 'Description (required)'
                            : 'Description'}
                    >
                        <input
                            type="text"
                            bind:value={description}
                            class="form-control"
                            class:is-invalid={descriptionMissing &&
                                descriptionTouched}
                            placeholder="Why do you need access?"
                            maxlength="2000"
                            onblur={() => (descriptionTouched = true)}
                        >
                        {#if descriptionMissing}
                            <small class="form-text text-muted">
                                A description is required for ticket requests.
                            </small>
                        {/if}
                    </FormGroup>

                    <FormGroup floating label="Duration">
                        <input
                            type="text"
                            bind:value={durationText}
                            class="form-control"
                            class:is-invalid={!!durationError}
                            placeholder="e.g. 8h, 30m, 1d"
                            oninput={() => (durationTouched = true)}
                        >
                        {#if durationError}
                            <div class="invalid-feedback">
                                {durationError}
                            </div>
                        {:else if maxDurationSeconds}
                            <small class="form-text text-muted">
                                Maximum:
                                {formatDurationAsHumantime(maxDurationSeconds)}
                            </small>
                        {:else}
                            <small class="form-text text-muted">
                                Examples: 30m, 8h, 1d, 2h30m
                            </small>
                        {/if}
                    </FormGroup>
                </form>
            {:else if requestableRoles}
                <EmptyState
                    title="No roles to request"
                    hint={unavailableRole
                        ? `${unavailableRole} cannot be requested.`
                        : ''}
                />
            {/if}
        </ModalBody>
        <ModalFooter>
            <AsyncButton
                color="primary"
                class="modal-button"
                click={createRequest}
                disabled={formInvalid || !requestableRoles?.length}
            >
                Submit request
            </AsyncButton>

            <Button
                class="modal-button"
                color="secondary"
                onclick={() => (showForm = false)}
            >
                Close
            </Button>
        </ModalFooter>
    </Modal>

    {#if requests}
        <h4 class="mt-4">My requests</h4>
        {#if requests.length}
            <div class="list-group list-group-flush mb-4">
                {#each visibleRequests as request (request.id)}
                    <div class="list-group-item gap-3">
                        <span
                            class={statusColor(request.status)}
                            title={request.status}
                        >
                            <Fa icon={statusIcon(request.status)} fw />
                        </span>
                        <div class="me-auto">
                            <strong>
                                {request.roleName ?? request.targetName}
                            </strong>
                            <small class="d-block text-muted">
                                {request.status}
                                {#if request.requestedDurationSeconds}
                                    {' · '}
                                    {formatDurationAsHumantime(
                                        request.requestedDurationSeconds,
                                    )}
                                {/if}
                                {#if request.status ===
                                    TicketRequestStatus.Approved &&
                                    request.grantExpiresAt}
                                    {@const ended =
                                        request.grantExpiresAt.getTime() <= now}
                                    · {ended ? 'Ended' : 'Ends'}
                                    {#key ended}
                                        <RelativeDate
                                            date={request.grantExpiresAt}
                                        />
                                    {/key}
                                {/if}
                                {#if request.deniedVia ===
                                    TicketRequestDeniedVia.Expiry}
                                    &mdash;
                                    <span>Expired: not decided in time</span>
                                {:else if request.denyReason}
                                    &mdash; {request.denyReason}
                                {/if}
                            </small>
                            {#if request.description}
                                <small class="d-block text-muted"
                                    >{request.description}</small
                                >
                            {/if}
                        </div>
                        <small class="text-muted flex-shrink-0">
                            <RelativeDate date={request.created} />
                        </small>
                    </div>
                {/each}
            </div>
            {#if !showAllRequests && requests.length > REQUEST_PAGE_SIZE}
                <Button color="link" onclick={() => (showAllRequests = true)}>
                    Show all {requests.length} requests
                </Button>
            {/if}
        {:else}
            <EmptyState title="No ticket requests yet" />
        {/if}
    {/if}

    {#if tickets}
        <h4 class="mt-4">Active tickets</h4>
        {#if tickets.length}
            <div class="list-group list-group-flush">
                {#each tickets as ticket (ticket.id)}
                    {@const expired =
                        ticket.expiry != null && ticket.expiry.getTime() <= now}
                    <div class="list-group-item gap-3">
                        <Fa icon={faTicket} fw class="text-success" />
                        <div class="me-auto">
                            <strong>{ticket.targetName}</strong>
                            {#if ticket.description}
                                <small class="d-block text-muted"
                                    >{ticket.description}</small
                                >
                            {/if}
                            {#if ticket.expiry}
                                <small class="d-block text-muted">
                                    {expired ? 'Expired' : 'Expires'}
                                    {#key expired}
                                        <RelativeDate date={ticket.expiry} />
                                    {/key}
                                </small>
                            {/if}
                            {#if ticket.usesLeft != null}
                                <small class="d-block text-muted">
                                    {ticket.usesLeft}
                                    uses left
                                </small>
                            {/if}
                        </div>
                        <small class="text-muted flex-shrink-0">
                            <RelativeDate date={ticket.created} />
                        </small>
                        <Button
                            color="link"
                            size="sm"
                            onclick={() => deleteTicket(ticket)}
                        >
                            {expired ? 'Dismiss' : 'Revoke'}
                        </Button>
                    </div>
                {/each}
            </div>
        {:else}
            <EmptyState title="No active self-service tickets" />
        {/if}
    {/if}
</Loadable>

<style lang="scss">
    .list-group-item {
        display: flex;
        align-items: center;
    }
</style>
