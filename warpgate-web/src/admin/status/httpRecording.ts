import type { Recording } from 'admin/lib/api'
import { fetchNdjson } from 'admin/player/rangeStream'

// A `data.ndjson` line of an HTTP recording: one request. Every field is
// shown as text only.
export interface HttpRequestLine {
    timestamp: string
    method: string
    path: string
    // A header whose value is not recorded has none
    request_headers: { name: string; value?: string | null }[]
    // Absent for a request without a body
    request_body?: {
        text?: string | null
        base64?: string | null
        truncated: boolean
        length: number
    } | null
    // Absent when no response came
    response_status?: number | null
    response_content_type?: string | null
    response_length?: number | null
}

// Newest first
export async function loadRequests(
    recording: Recording,
): Promise<HttpRequestLine[]> {
    const lines = await fetchNdjson<HttpRequestLine>(
        `/@warpgate/admin/api/recordings/${recording.id}/data`,
    )
    return lines.sort(
        (a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp),
    )
}

// One header per line; a header whose value is not recorded by name only
export function headersText(line: HttpRequestLine): string {
    return line.request_headers
        .map(h => (h.value == null ? h.name : `${h.name}: ${h.value}`))
        .join('\n')
}
