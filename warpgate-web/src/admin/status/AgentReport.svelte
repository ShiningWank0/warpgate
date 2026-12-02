<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import { type AgentReportDetail, api } from 'admin/lib/api'
    import { stringifyError } from 'common/errors'
    import Loadable from 'common/Loadable.svelte'
    import RelativeDate from 'common/RelativeDate.svelte'
    import { setCurrentSidebarSubtitle } from 'common/sidebarState.svelte'
    import { link } from 'svelte-spa-router'
    import PermissionGate from '../lib/PermissionGate.svelte'
    import { kindLabel, severityClass } from './agentReports'

    interface Props {
        params: { id: string }
    }

    let { params }: Props = $props()

    let report: AgentReportDetail | undefined = $state()
    let error: string | null = $state(null)
    setCurrentSidebarSubtitle(() => report?.title)

    const loadPromise = (async () => {
        try {
            report = await api.getAgentReport({ id: params.id })
        } catch (e) {
            error = await stringifyError(e)
        }
    })()
</script>

<PermissionGate
    perm="sessionsView"
    message="You have no permission to view agent reports."
>
    <Loadable promise={loadPromise}>
        {#if error}
            <Alert color="danger">{error}</Alert>
        {/if}
        {#if report}
            <div class="page-summary-bar">
                <span class="badge me-2 {severityClass(report.severity)}">
                    {report.severity ?? 'unknown'}
                </span>
                <h1 class="title">{report.title}</h1>
            </div>

            <dl class="row">
                <dt class="col-sm-3">Kind</dt>
                <dd class="col-sm-9">{kindLabel(report.kind)}</dd>
                <dt class="col-sm-3">Agent</dt>
                <dd class="col-sm-9">
                    {#if report.agentId}
                        <a href="/manage/agents/{report.agentId}" use:link
                            >{report.agentUsername}</a
                        >
                    {:else}
                        {report.agentUsername}
                        (deleted)
                    {/if}
                </dd>
                <dt class="col-sm-3">Filed</dt>
                <dd class="col-sm-9">
                    <RelativeDate date={report.created} />
                    <small class="text-muted ms-2"
                        >{report.created.toISOString()}</small
                    >
                </dd>
                {#if report.targetName}
                    <dt class="col-sm-3">Target</dt>
                    <dd class="col-sm-9">
                        {report.targetName}
                        {#if !report.targetId}
                            (deleted)
                        {/if}
                    </dd>
                {/if}
                {#if report.ticketRequestId}
                    <dt class="col-sm-3">Ticket request</dt>
                    <dd class="col-sm-9">
                        <code>{report.ticketRequestId}</code>
                    </dd>
                {/if}
                {#if report.sessionId}
                    <dt class="col-sm-3">Session</dt>
                    <dd class="col-sm-9">
                        <a href="/status/sessions/{report.sessionId}" use:link
                            ><code>{report.sessionId}</code></a
                        >
                    </dd>
                {/if}
                {#if report.credentialId}
                    <dt class="col-sm-3">Credential</dt>
                    <dd class="col-sm-9"><code>{report.credentialId}</code></dd>
                {/if}
            </dl>

            <h2 class="h5">Report</h2>
            <p class="text-muted small">
                Written by the agent. Shown as plain text: links and markup in
                it are not followed or rendered.
            </p>
            <!-- Text interpolation only: never {@html} for agent output. -->
            <pre class="report-body">{report.body}</pre>
        {/if}
    </Loadable>
</PermissionGate>

<style lang="scss">
    .title {
        overflow-wrap: anywhere;
    }

    .report-body {
        white-space: pre-wrap;
        overflow-wrap: anywhere;
        max-height: 70vh;
        overflow: auto;
        padding: 1rem;
        border: 1px solid var(--bs-border-color);
        border-radius: var(--bs-border-radius);
    }
</style>
