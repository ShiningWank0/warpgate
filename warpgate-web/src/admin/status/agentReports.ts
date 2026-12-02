import type { AgentReportKind, AgentReportSeverity } from 'admin/lib/api'

export function kindLabel(kind: AgentReportKind | undefined | null): string {
    switch (kind) {
        case 'periodic_check':
            return 'Periodic check'
        case 'vulnerability':
            return 'Vulnerability'
        case 'work_log':
            return 'Work log'
        default:
            return 'Unknown kind'
    }
}

export function severityClass(
    severity: AgentReportSeverity | undefined | null,
): string {
    switch (severity) {
        case 'critical':
            return 'bg-danger'
        case 'high':
            return 'bg-warning text-dark'
        case 'medium':
            return 'bg-info text-dark'
        case 'low':
            return 'bg-secondary'
        default:
            return 'bg-light text-dark'
    }
}
