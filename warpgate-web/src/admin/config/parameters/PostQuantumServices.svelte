<script lang="ts">
    import { PostQuantumService } from 'admin/lib/api'
    import { withMember } from 'common/helpers'

    interface Props {
        services: PostQuantumService[]
    }

    let { services = $bindable() }: Props = $props()

    // Fork: usage reporting is removed, so Analytics is not shown. A stored
    // Analytics value is kept on save: each switch changes only its service.
    const SERVICE_LABELS: Partial<Record<PostQuantumService, string>> = {
        [PostQuantumService.Ldap]: 'LDAP',
        [PostQuantumService.Sso]: __t('SSO providers'),
        [PostQuantumService.SecretBackends]: __t('Secret backends'),
        [PostQuantumService.RecordingStorage]: __t('Recording storage'),
        [PostQuantumService.Aws]: __t('AWS APIs'),
        [PostQuantumService.Gitops]: 'GitOps',
        [PostQuantumService.Slack]: 'Slack',
        [PostQuantumService.Discord]: 'Discord',
    }
    const SHOWN = Object.values(PostQuantumService).filter(
        service => SERVICE_LABELS[service] !== undefined,
    )
</script>

<table class="table table-sm align-middle w-auto mb-2">
    <thead>
        <tr>
            <th scope="col" class="fw-normal text-body-secondary pe-5">
                Service
            </th>
            <th scope="col" class="fw-normal text-body-secondary">
                Warpgate &rarr; Service
            </th>
        </tr>
    </thead>
    <tbody>
        {#each SHOWN as service (service)}
            {@const label = SERVICE_LABELS[service] ?? service}
            <tr>
                <th scope="row" class="fw-normal pe-5">{label}</th>
                <td>
                    <div class="form-check form-switch mb-0">
                        <input
                            type="checkbox"
                            class="form-check-input"
                            aria-label="Require post-quantum key exchange to {label}"
                            checked={services.includes(service)}
                            onchange={e => {
                                services = withMember(
                                    services,
                                    service,
                                    e.currentTarget.checked,
                                )
                            }}
                        >
                    </div>
                </td>
            </tr>
        {/each}
    </tbody>
</table>
