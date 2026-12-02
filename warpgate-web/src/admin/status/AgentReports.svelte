<script lang="ts">
    import { Input } from '@sveltestrap/sveltestrap'
    import {
        type AgentModel,
        type AgentReportKind,
        type AgentReportSeverity,
        type AgentReportSummary,
        api,
    } from 'admin/lib/api'
    import ItemList, {
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { from, type Observable } from 'rxjs'
    import { link } from 'svelte-spa-router'
    import PermissionGate from '../lib/PermissionGate.svelte'
    import { adminPermissions } from '../lib/store'
    import { kindLabel, severityClass } from './agentReports'

    let kind: AgentReportKind | '' = $state('')
    let severity: AgentReportSeverity | '' = $state('')
    let agentId = $state('')
    let since = $state('')
    let until = $state('')
    let agents: AgentModel[] = $state([])

    if ($adminPermissions.sessionsView) {
        api.getAgents()
            .then(list => {
                agents = list
            })
            .catch(() => {
                // The filter still works by id; the list is a convenience.
            })
    }

    // Dates from the inputs are local days; `until` includes its whole day.
    function dayStart(value: string, plusDays = 0): Date | undefined {
        if (!value) {
            return undefined
        }
        const date = new Date(`${value}T00:00:00`)
        date.setDate(date.getDate() + plusDays)
        return date
    }

    const filterKey = $derived(
        JSON.stringify([kind, severity, agentId, since, until]),
    )

    function load(
        options: LoadOptions,
    ): Observable<PaginatedResponse<AgentReportSummary>> {
        if (!$adminPermissions.sessionsView) {
            return from(Promise.resolve({ items: [], offset: 0, total: 0 }))
        }
        return from(
            api.getAgentReports({
                kind: kind || undefined,
                severity: severity || undefined,
                agentId: agentId || undefined,
                since: dayStart(since),
                until: dayStart(until, 1),
                offset: options.offset,
                limit: options.limit,
            }),
        )
    }
</script>

<OnboardingHint>
    Reports filed by agent accounts: periodic checks, vulnerability
    investigations and work logs. Warpgate keeps the full report; chat
    notifications only link here. Report text is written by the agent and is
    shown as plain text.
</OnboardingHint>

<PermissionGate
    perm="sessionsView"
    message="You have no permission to view agent reports."
>
    <div class="page-summary-bar">
        <h1>agent reports</h1>
    </div>

    <div class="filters d-flex flex-wrap gap-2 mb-3">
        <Input type="select" bind:value={kind} aria-label="Kind">
            <option value="">Any kind</option>
            <option value="periodic_check">Periodic check</option>
            <option value="vulnerability">Vulnerability</option>
            <option value="work_log">Work log</option>
        </Input>
        <Input type="select" bind:value={severity} aria-label="Severity">
            <option value="">Any severity</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
        </Input>
        <Input type="select" bind:value={agentId} aria-label="Agent">
            <option value="">Any agent</option>
            {#each agents as agent (agent.id)}
                <option value={agent.id}>{agent.username}</option>
            {/each}
        </Input>
        <Input type="date" bind:value={since} aria-label="From" />
        <Input type="date" bind:value={until} aria-label="To" />
    </div>

    {#key filterKey}
        <ItemList {load}>
            {#snippet item(report)}
                <a
                    class="list-group-item list-group-item-action"
                    href="/status/agent-reports/{report.id}"
                    use:link
                >
                    <span class="badge me-2 {severityClass(report.severity)}">
                        {report.severity ?? 'unknown'}
                    </span>
                    <div class="me-auto title">
                        <strong>{report.title}</strong>
                        <small class="d-block text-muted">
                            {kindLabel(report.kind)}
                            · {report.agentUsername}
                            {#if report.targetName}
                                · {report.targetName}
                            {/if}
                        </small>
                    </div>
                    <small class="text-muted ms-3">
                        <RelativeDate date={report.created} />
                    </small>
                </a>
            {/snippet}
            {#snippet empty()}
                <div class="text-muted">No reports match these filters.</div>
            {/snippet}
        </ItemList>
    {/key}
</PermissionGate>

<style lang="scss">
    .list-group-item {
        display: flex;
        align-items: center;
    }

    .title {
        min-width: 0;
        overflow-wrap: anywhere;
    }

    .filters > :global(*) {
        width: auto;
    }
</style>
