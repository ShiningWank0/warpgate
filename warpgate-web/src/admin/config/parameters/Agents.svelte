<script lang="ts">
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import Section from 'admin/lib/Section.svelte'
    import OperationalSettings, {
        type OperationalField,
    } from './OperationalSettings.svelte'

    const limits: OperationalField[] = [
        {
            key: 'agents.credential_max_lifetime',
            label: 'Maximum credential lifetime',
            description: 'New credentials only. Unlimited: expiry optional.',
        },
        {
            key: 'agents.reports.retention',
            label: 'Report retention',
            description: 'Older reports are deleted at the next cleanup.',
        },
        {
            key: 'agents.reports.max_per_agent',
            label: 'Maximum reports per agent',
            description: 'New reports are refused at this number.',
        },
    ]
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <h1>agents</h1>
    </div>

    <PermissionGate
        perm="configEdit"
        message="You have no permission to edit global parameters."
    >
        <Section id="limits" title="Limits">
            <OperationalSettings fields={limits} />
        </Section>
    </PermissionGate>
</div>
