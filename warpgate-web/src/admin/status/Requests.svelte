<script lang="ts">
    import {
        faComputer,
        faEllipsisVertical,
        faTicket,
    } from '@fortawesome/free-solid-svg-icons'
    import {
        Alert,
        Button,
        ButtonGroup,
        Dropdown,
        DropdownItem,
        DropdownMenu,
        DropdownToggle,
        FormGroup,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import {
        ApprovalScope,
        api,
        type LoginApprovalItem,
        type SessionApprovalItem,
        type TicketRequest,
    } from 'admin/lib/api'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import {
        loadApprovedRequests,
        loadPendingRequests,
        watchPendingRequests,
    } from 'common/approvalRequests'
    import DelayedSpinner from 'common/DelayedSpinner.svelte'
    import { formatDurationAsHumantime } from 'common/duration'
    import EmptyState from 'common/EmptyState.svelte'
    import { errorStatus, stringifyError } from 'common/errors'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import OwnLoginRequests from 'common/OwnLoginRequests.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import Fa from 'svelte-fa'

    // `heavy` is decided by the server (marked by hand, any command or
    // unmasked secrets); a request with several roles would be heavy if any
    // one is. Any command and unmasked secrets are also shown as facts.
    function isHeavy(ticket: TicketRequest): boolean {
        return ticket.heavy
    }

    function hasFacts(ticket: TicketRequest): boolean {
        return ticket.anyCommand || ticket.secretsUnmasked
    }

    function subject(ticket: TicketRequest): string {
        return (
            ticket.roleName ??
            ticket.targetName ??
            ticket.roleId ??
            ticket.targetId ??
            ''
        )
    }

    // One inbox entry, whichever kind of request produced it. `at` is the
    // shared sort key so both kinds interleave chronologically, and `key`
    // identifies the entry in the list: a session holds a question per gated
    // target it reaches, so its id alone does not distinguish them.
    type Entry = { key: string; at: Date } & (
        | { kind: 'session'; session: SessionApprovalItem }
        | { kind: 'ticket'; ticket: TicketRequest }
    )

    let sessions: SessionApprovalItem[] = $state([])
    let tickets: TicketRequest[] = $state([])

    // Approvals still in force, which can be cancelled. One cancelled here
    // stays in the list, shown as cancelled, until the page is left.
    type Approved = { key: string; at: Date } & (
        | { kind: 'login'; login: LoginApprovalItem }
        | { kind: 'ticket'; ticket: TicketRequest }
    )
    type Cancelled = { roleKept: boolean }
    let approvedLogins: LoginApprovalItem[] = $state([])
    let approvedTickets: TicketRequest[] = $state([])
    let cancelledHere: { entry: Approved; result: Cancelled }[] = $state([])
    let cancelTarget: Approved | undefined = $state()
    let cancelError: string | undefined = $state()
    // Separate slots: a background refresh must not eat the message telling
    // the admin their action failed, and an action must not hide a list that
    // has stopped loading.
    let loadError: string | undefined = $state()
    let actionError: string | undefined = $state()
    let error = $derived(actionError ?? loadError)
    // Gates the first render only; the watch drives every refresh after it.
    let loaded = $state(false)

    let approvalRequest: TicketRequest | undefined = $state()
    let denyModalRequest: TicketRequest | undefined = $state()
    let denyReason = $state('')
    let denyError: string | undefined = $state()

    let canSeeSessions = $derived($adminPermissions.approveSessions)
    let canManageTickets = $derived($adminPermissions.ticketRequestsManage)

    // Oldest first: the longest-waiting request is the one to action next.
    let entries: Entry[] = $derived(
        [
            ...sessions.map(
                (session): Entry => ({
                    kind: 'session',
                    key: `session:${session.id}:${session.target}`,
                    at: session.started,
                    session,
                }),
            ),
            ...tickets.map(
                (ticket): Entry => ({
                    kind: 'ticket',
                    key: `ticket:${ticket.id}`,
                    at: ticket.created,
                    ticket,
                }),
            ),
        ].sort((a, b) => a.at.getTime() - b.at.getTime()),
    )

    let approved: Approved[] = $derived(
        [
            ...approvedLogins.map(
                (login): Approved => ({
                    kind: 'login',
                    key: `login:${login.id}:${login.target}:${login.question}`,
                    at: login.resolvedAt ?? login.started,
                    login,
                }),
            ),
            ...approvedTickets.map(
                (ticket): Approved => ({
                    kind: 'ticket',
                    key: `ticket:${ticket.id}`,
                    at: ticket.resolvedAt ?? ticket.created,
                    ticket,
                }),
            ),
        ]
            .filter(a => !cancelledHere.some(c => c.entry.key === a.key))
            .sort((a, b) => a.at.getTime() - b.at.getTime()),
    )

    // Swallows the error so a failed background refresh leaves the last known
    // list on screen instead of blanking the inbox.
    async function refresh() {
        try {
            const permissions = { canSeeSessions, canManageTickets }
            const [result, inForce] = await Promise.all([
                loadPendingRequests(permissions),
                loadApprovedRequests(permissions),
            ])
            sessions = result.sessions
            tickets = result.tickets
            approvedLogins = inForce.logins
            approvedTickets = inForce.tickets
            loadError = undefined
        } catch (err) {
            loadError = await stringifyError(err)
        }
        loaded = true
    }

    // Returned from the effect, not registered with onDestroy: re-running the
    // effect must tear down the previous watch, which onDestroy (scoped to the
    // component) would defer until unmount, leaking a socket per run.
    $effect(() =>
        watchPendingRequests({ canSeeSessions, canManageTickets }, () => {
            void refresh()
        }),
    )

    // A 404 means someone else already resolved it, or the held session gave
    // up waiting — the entry is simply gone. It answers with no body, so it
    // needs saying here; a shared queue produces it routinely and "API error:"
    // with nothing after it explains nothing.
    // A 409 on approving a role request: the role was made heavier after this
    // list was drawn, so what was approved is not what was shown.
    async function describeFailure(err: unknown): Promise<string> {
        const status = errorStatus(err)
        if (status === 404) {
            return 'This request is no longer waiting — someone else answered it, or the session gave up.'
        }
        if (status === 409) {
            return 'The role now allows more than shown here. Look at the request again.'
        }
        return await stringifyError(err)
    }

    // Rethrows so the button that ran it marks the failure, and reloads either
    // way: a failed action usually means the entry has moved on without us.
    async function runAction(action: () => Promise<unknown>): Promise<void> {
        actionError = undefined
        try {
            await action()
        } catch (err) {
            actionError = await describeFailure(err)
            throw err
        } finally {
            await refresh()
        }
    }

    // The target is echoed with the decision so it lands on the question this
    // list rendered — a request reopened for another target since then reads
    // as already gone (404) rather than getting an answer meant for this one.
    async function approveSession(
        item: SessionApprovalItem,
        scope: ApprovalScope,
    ) {
        await runAction(() =>
            api.approveSession({
                id: item.id,
                approveSessionRequest: { scope, target: item.target },
            }),
        )
    }

    async function rejectSession(item: SessionApprovalItem) {
        await runAction(() =>
            api.rejectSession({
                id: item.id,
                rejectSessionRequest: { target: item.target },
            }),
        )
    }

    async function approveTicket() {
        if (!approvalRequest) return
        // The weight shown here goes with the approval; the server refuses
        // a role that is heavier now (the heavy mark is only audited)
        const { id, anyCommand, secretsUnmasked, heavy } = approvalRequest
        try {
            await runAction(() =>
                api.approveTicketRequest({
                    id,
                    anyCommand,
                    secretsUnmasked,
                    heavy,
                }),
            )
        } finally {
            approvalRequest = undefined
        }
    }

    // Asked once, in the modal; reports into it. A 409 means there was
    // nothing left to cancel (already cancelled, or ended meanwhile).
    async function cancelApproval() {
        const entry = cancelTarget
        if (!entry) {
            return
        }
        cancelError = undefined
        let result: Cancelled
        try {
            if (entry.kind === 'ticket') {
                const cancelled = await api.cancelTicketRequest({
                    id: entry.ticket.id,
                })
                result = { roleKept: cancelled.roleKept ?? false }
            } else {
                await api.cancelLoginApproval({
                    id: entry.login.id,
                    cancelLoginApprovalRequest: {
                        target: entry.login.target,
                        question: entry.login.question,
                    },
                })
                result = { roleKept: false }
            }
        } catch (err) {
            const status = errorStatus(err)
            cancelError =
                status === 404 || status === 409
                    ? 'This approval has already ended or was cancelled.'
                    : await stringifyError(err)
            await refresh()
            throw err
        }
        cancelledHere = [...cancelledHere, { entry, result }]
        cancelTarget = undefined
        await refresh()
    }

    // Reports into the modal it is run from, not the page behind it.
    async function denyTicket() {
        if (!denyModalRequest) {
            return
        }
        denyError = undefined
        try {
            await api.denyTicketRequest({
                id: denyModalRequest.id,
                denyTicketRequestBody: { reason: denyReason || undefined },
            })
        } catch (err) {
            denyError = await describeFailure(err)
            throw err
        }
        denyModalRequest = undefined
        denyReason = ''
        await refresh()
    }
</script>

<!-- The same wording as the chat posts (warpgate-common/src/request_weight.rs) -->
{#snippet heavyMarker()}
    ⚠️ Heavy request
{/snippet}

{#snippet roleFacts(ticket: TicketRequest)}
    {ticket.anyCommand && ticket.secretsUnmasked
        ? 'Any command, secrets not masked'
        : ticket.anyCommand
          ? 'Any command'
          : 'Secrets not masked'}
{/snippet}

<div class="page-summary-bar">
    <h1>requests</h1>
</div>

<OnboardingHint>
    When your user requests a ticket or a just-in-time session approval, the
    request will appear here.
</OnboardingHint>

<OwnLoginRequests hideWhenEmpty />

{#if !canSeeSessions && !canManageTickets}
    <Alert color="warning">You have no permission to view requests.</Alert>
{:else}
    {#if error}
        <Alert color="danger">{error}</Alert>
    {/if}

    {#if !loaded}
        <DelayedSpinner />
    {:else}
        {#if !entries.length}
            <EmptyState title="Nothing right now" />
        {/if}

        <div class="list-group list-group-flush">
            {#each entries as entry (entry.key)}
                <div class="list-group-item d-flex align-items-center gap-4">
                    {#if entry.kind === 'session'}
                        <Fa icon={faComputer} fw />
                        <div>
                            <div>
                                <strong>{entry.session.username}</strong>
                                <span class="text-muted">
                                    is connecting to
                                </span>
                                <strong>{entry.session.target}</strong>
                            </div>
                            <div class="small text-muted">
                                {#if entry.session.address}
                                    {entry.session.address}
                                    ·
                                {/if}
                                <RelativeDate date={entry.session.started} />
                            </div>
                        </div>

                        <div class="ms-auto d-flex align-items-center">
                            <ButtonGroup>
                                {#if entry.session.cachingGraceSeconds}
                                    <AsyncButton
                                        color="success"
                                        click={() =>
                                            approveSession(
                                                entry.session,
                                                ApprovalScope.Target,
                                            )}
                                    >
                                        Approve for
                                        {formatDurationAsHumantime(
                                            entry.session.cachingGraceSeconds,
                                        )}
                                    </AsyncButton>
                                    <Dropdown class="btn-group">
                                        <DropdownToggle
                                            color="success"
                                            class="px-3"
                                        >
                                            <Fa icon={faEllipsisVertical} />
                                        </DropdownToggle>

                                        <DropdownMenu end>
                                            <DropdownItem
                                                onclick={() =>
                                                    approveSession(
                                                        entry.session,
                                                        ApprovalScope.AllTargets,
                                                    )}
                                            >
                                                Approve for all targets for
                                                {formatDurationAsHumantime(
                                                    entry.session
                                                        .cachingGraceSeconds,
                                                )}
                                            </DropdownItem>
                                            <DropdownItem
                                                onclick={() =>
                                                    approveSession(
                                                        entry.session,
                                                        ApprovalScope.Once,
                                                    )}
                                            >
                                                Approve this time only
                                            </DropdownItem>
                                        </DropdownMenu>
                                    </Dropdown>
                                {:else}
                                    <AsyncButton
                                        color="success"
                                        click={() =>
                                            approveSession(
                                                entry.session,
                                                ApprovalScope.Once,
                                            )}
                                    >
                                        Approve
                                    </AsyncButton>
                                {/if}
                                <AsyncButton
                                    color="danger"
                                    click={() => rejectSession(entry.session)}
                                >
                                    Reject
                                </AsyncButton>
                            </ButtonGroup>
                        </div>
                    {:else}
                        <Fa icon={faTicket} fw />
                        <div>
                            {#if isHeavy(entry.ticket)}
                                <div class="text-danger fw-bold">
                                    {@render heavyMarker()}
                                </div>
                            {/if}
                            {#if hasFacts(entry.ticket)}
                                <div class="text-muted small">
                                    {@render roleFacts(entry.ticket)}
                                </div>
                            {/if}
                            <div>
                                <strong>
                                    {entry.ticket.username ??
                                        entry.ticket.userId}
                                </strong>
                                <span class="text-muted">
                                    {entry.ticket.roleId
                                        ? 'requests the role'
                                        : 'requests access to'}
                                </span>
                                <strong>{subject(entry.ticket)}</strong>
                            </div>
                            {#if !entry.ticket.permanent}
                                <div>
                                    <strong>
                                        Duration:
                                        {entry.ticket.requestedDurationSeconds
                                            ? formatDurationAsHumantime(
                                                  entry.ticket
                                                      .requestedDurationSeconds,
                                              )
                                            : 'Unlimited'}
                                    </strong>
                                </div>
                            {/if}
                            <div class="small text-muted">
                                {#if entry.ticket.permanent}
                                    Permanent ·
                                {/if}
                                <RelativeDate date={entry.ticket.created} />
                                {#if entry.ticket.description}
                                    <div>{entry.ticket.description}</div>
                                {/if}
                            </div>
                        </div>

                        <ButtonGroup class="ms-auto">
                            <Button
                                color="success"
                                onclick={() => {
                                    approvalRequest = entry.ticket
                                }}
                            >
                                Review
                            </Button>
                            <Button
                                color="danger"
                                onclick={() => {
                                    denyModalRequest = entry.ticket
                                    denyReason = ''
                                    denyError = undefined
                                }}
                            >
                                Reject
                            </Button>
                        </ButtonGroup>
                    {/if}
                </div>
            {/each}
        </div>

        {#if approved.length || cancelledHere.length}
            <h5 class="mt-4 mb-3">Approved</h5>
            <div class="list-group list-group-flush">
                {#each cancelledHere as { entry, result } (entry.key)}
                    <div
                        class="list-group-item d-flex align-items-center gap-4"
                    >
                        {@render approvedItem(entry)}
                        <div class="ms-auto text-end">
                            <div class="text-secondary">Cancelled</div>
                            {#if result.roleKept}
                                <div class="small text-muted">
                                    The role stays in force another way.
                                </div>
                            {/if}
                        </div>
                    </div>
                {/each}
                {#each approved as entry (entry.key)}
                    <div
                        class="list-group-item d-flex align-items-center gap-4"
                    >
                        {@render approvedItem(entry)}
                        <Button
                            class="ms-auto"
                            color="danger"
                            outline
                            onclick={() => {
                                cancelTarget = entry
                                cancelError = undefined
                            }}
                        >
                            Cancel approval
                        </Button>
                    </div>
                {/each}
            </div>
        {/if}
    {/if}
{/if}

{#snippet approvedItem(entry: Approved)}
    {#if entry.kind === 'login'}
        <Fa icon={faComputer} fw />
        <div>
            <div>
                <strong>{entry.login.username}</strong>
                <span class="text-muted">was approved to connect to</span>
                <strong>{entry.login.target}</strong>
            </div>
            <div class="small text-muted">
                {#if entry.login.address}
                    {entry.login.address}
                    ·
                {/if}
                <RelativeDate date={entry.at} />
                {#if entry.login.reusableUntil}
                    · Reused until
                    <RelativeDate date={entry.login.reusableUntil} />
                {/if}
            </div>
        </div>
    {:else}
        <Fa icon={faTicket} fw />
        <div>
            <div>
                <strong>
                    {entry.ticket.username ?? entry.ticket.userId}
                </strong>
                <span class="text-muted">was granted the role</span>
                <strong>{subject(entry.ticket)}</strong>
            </div>
            {#if entry.ticket.grantExpiresAt}
                <div class="small text-muted">
                    Ends
                    <RelativeDate date={entry.ticket.grantExpiresAt} />
                </div>
            {/if}
        </div>
    {/if}
{/snippet}

<Modal isOpen={!!cancelTarget} toggle={() => (cancelTarget = undefined)}>
    <ModalBody>
        {#if cancelError}
            <Alert color="danger">{cancelError}</Alert>
        {/if}
        {#if cancelTarget}
            <p>Cancel this approval?</p>
            <p class="mb-0 text-muted">
                {#if cancelTarget.kind === 'ticket'}
                    The role this approval granted ends now, and the sessions
                    that need it close.
                {:else}
                    This connection closes now, and the approval is not reused.
                {/if}
            </p>
        {/if}
    </ModalBody>
    <ModalFooter>
        <AsyncButton class="modal-button" color="danger" click={cancelApproval}>
            Cancel approval
        </AsyncButton>
        <Button
            class="modal-button"
            color="secondary"
            onclick={() => (cancelTarget = undefined)}
        >
            Keep
        </Button>
    </ModalFooter>
</Modal>

<Modal isOpen={!!approvalRequest} toggle={() => (approvalRequest = undefined)}>
    <ModalBody>
        {#if approvalRequest}
            {#if isHeavy(approvalRequest)}
                <Alert color="danger" fade={false}>
                    {@render heavyMarker()}
                </Alert>
            {/if}
            {#if hasFacts(approvalRequest)}
                <p class="text-muted">
                    {@render roleFacts(approvalRequest)}
                </p>
            {/if}
            <p>
                {#if approvalRequest.requestedDurationSeconds}
                    Grant {subject(approvalRequest)} to
                    {approvalRequest.username ?? approvalRequest.userId}
                    for
                    {formatDurationAsHumantime(
                        approvalRequest.requestedDurationSeconds,
                    )}?
                {:else}
                    Grant {subject(approvalRequest)} to
                    {approvalRequest.username ?? approvalRequest.userId}?
                {/if}
            </p>
            {#if !approvalRequest.roleId}
                <p class="mb-0 text-muted">
                    Requests for a target can no longer be approved. Deny it;
                    the requester can ask for a role instead.
                </p>
            {:else if approvalRequest.permanent}
                <p class="mb-0 text-muted">
                    Permanent requests can no longer be approved. Deny it; the
                    requester can ask for a limited time instead.
                </p>
            {:else}
                <p class="mb-0 text-muted">
                    The role is removed again when the time is up.
                </p>
            {/if}
        {/if}
    </ModalBody>
    <ModalFooter>
        <AsyncButton class="modal-button" color="success" click={approveTicket}>
            Approve
        </AsyncButton>
        <Button
            class="modal-button"
            color="secondary"
            onclick={() => (approvalRequest = undefined)}
        >
            Cancel
        </Button>
    </ModalFooter>
</Modal>

<Modal
    isOpen={!!denyModalRequest}
    toggle={() => (denyModalRequest = undefined)}
>
    <ModalBody>
        {#if denyError}
            <Alert color="danger">{denyError}</Alert>
        {/if}
        {#if denyModalRequest}
            <p>
                Deny the request from
                {denyModalRequest.username ?? denyModalRequest.userId}
                for {subject(denyModalRequest)}?
            </p>
            <FormGroup floating label="Reason (optional)">
                <input
                    type="text"
                    bind:value={denyReason}
                    class="form-control"
                    placeholder="Why is this being denied?"
                    maxlength="2000"
                >
            </FormGroup>
        {/if}
    </ModalBody>
    <ModalFooter>
        <AsyncButton class="modal-button" color="danger" click={denyTicket}>
            Deny
        </AsyncButton>
        <Button
            class="modal-button"
            color="secondary"
            onclick={() => (denyModalRequest = undefined)}
        >
            Cancel
        </Button>
    </ModalFooter>
</Modal>
