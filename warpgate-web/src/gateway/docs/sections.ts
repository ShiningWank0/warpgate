// Fork: the sections of the documentation page (gateway/Docs.svelte), one
// per protocol, in the order shown. Static: nothing here comes from the
// running instance.
import { TargetKind } from 'gateway/lib/api'

export interface DocsSection {
    kind: TargetKind
    // Part of the page's address: #/docs/<slug>
    slug: string
    title: string
}

export const protocolSections: DocsSection[] = [
    { kind: TargetKind.Ssh, slug: 'ssh', title: 'SSH' },
    { kind: TargetKind.Http, slug: 'http', title: 'HTTP' },
    { kind: TargetKind.MySql, slug: 'mysql', title: 'MySQL' },
    { kind: TargetKind.Postgres, slug: 'postgres', title: 'PostgreSQL' },
    { kind: TargetKind.Kubernetes, slug: 'kubernetes', title: 'Kubernetes' },
    { kind: TargetKind.Rdp, slug: 'rdp', title: 'RDP' },
    { kind: TargetKind.Vnc, slug: 'vnc', title: 'VNC' },
]

/** The documentation page's address for a protocol's section */
export function docsLink(kind: TargetKind): string | undefined {
    const section = protocolSections.find(s => s.kind === kind)
    return section && `/@warpgate/#/docs/${section.slug}`
}

/** A section of the documentation page that is not one protocol */
export interface TopicSection {
    // Part of the page's address: #/docs/<slug>
    slug: string
    title: string
}

export const topicSections: TopicSection[] = [
    { slug: 'recording-encryption', title: 'Recording encryption' },
]
