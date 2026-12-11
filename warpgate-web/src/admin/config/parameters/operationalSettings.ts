// Configuration-file settings that an administrator can also save here.
// Mirrors warpgate-common/src/setting_overrides.rs: the same duration syntax
// and the same ranges. The server checks again and is the authority.

const MINUTE = 60
const HOUR = 60 * MINUTE
const DAY = 24 * HOUR

export type SettingKind =
    | { type: 'duration'; min: number; max: number; unlimited: boolean }
    | { type: 'count'; min: number; max: number }
    | { type: 'switch' }

export const SETTING_KINDS: Record<string, SettingKind> = {
    'agents.credential_max_lifetime': {
        type: 'duration',
        min: HOUR,
        max: 3650 * DAY,
        unlimited: true,
    },
    'agents.reports.retention': {
        type: 'duration',
        min: DAY,
        max: 3650 * DAY,
        unlimited: false,
    },
    'agents.reports.max_per_agent': { type: 'count', min: 1, max: 1000000 },
    'log.retention': {
        type: 'duration',
        min: DAY,
        max: 3650 * DAY,
        unlimited: false,
    },
    'log.audit_retention': {
        type: 'duration',
        min: DAY,
        max: 3650 * DAY,
        unlimited: false,
    },
    'ssh.session_open_timeout': {
        type: 'duration',
        min: 10,
        max: DAY,
        unlimited: true,
    },
    'ssh.session_max_age': {
        type: 'duration',
        min: MINUTE,
        max: 30 * DAY,
        unlimited: true,
    },
    'ssh.shell_command_detection': { type: 'switch' },
}

const UNITS: Record<string, number> = {
    s: 1,
    sec: 1,
    secs: 1,
    second: 1,
    seconds: 1,
    m: MINUTE,
    min: MINUTE,
    mins: MINUTE,
    minute: MINUTE,
    minutes: MINUTE,
    h: HOUR,
    hr: HOUR,
    hrs: HOUR,
    hour: HOUR,
    hours: HOUR,
    d: DAY,
    day: DAY,
    days: DAY,
    w: 7 * DAY,
    week: 7 * DAY,
    weeks: 7 * DAY,
}

/** `30m`, `12h`, `7d`, `1h 30m` in seconds; null if not a duration */
export function parseDuration(text: string): number | null {
    const trimmed = text.trim()
    if (trimmed === '') {
        return null
    }
    const part = /^(\d+)\s*([a-zA-Z]+)\s*/
    let rest = trimmed
    let total = 0
    while (rest.length > 0) {
        const match = part.exec(rest)
        if (!match) {
            return null
        }
        const unit = UNITS[match[2] ?? '']
        if (unit === undefined) {
            return null
        }
        total += Number(match[1]) * unit
        rest = rest.slice(match[0].length)
    }
    return Number.isSafeInteger(total) ? total : null
}

/** Seconds in the largest unit that divides them: `7d`, `12h`, `30m` */
export function formatSeconds(seconds: number): string {
    if (seconds === 0) {
        return '0s'
    }
    if (seconds % DAY === 0) {
        return `${seconds / DAY}d`
    }
    if (seconds % HOUR === 0) {
        return `${seconds / HOUR}h`
    }
    if (seconds % MINUTE === 0) {
        return `${seconds / MINUTE}m`
    }
    return `${seconds}s`
}

/**
 * A length of time for a sentence, in the page's language: `1d` in
 * English, 「1日」 in Japanese. The same unit as `formatSeconds`. What
 * the admin types and what the inputs show stay in the `1d` form.
 */
export function durationText(seconds: number): string {
    // Keys of one letter are not collected from template literals, so these
    // are passed as they are (listed in fork-i18n/dynamic-texts.txt)
    if (seconds !== 0 && seconds % DAY === 0) {
        return __t('{0}d', seconds / DAY)
    }
    if (seconds !== 0 && seconds % HOUR === 0) {
        return __t('{0}h', seconds / HOUR)
    }
    if (seconds !== 0 && seconds % MINUTE === 0) {
        return __t('{0}m', seconds / MINUTE)
    }
    return __t('{0}s', seconds)
}

/**
 * A bound the server sent (`49h`, `1d`, or a count such as `1000000`) for
 * a sentence: a duration of a duration setting through `durationText`,
 * anything else (a count, a key this page does not know, a value that does
 * not parse) exactly as sent.
 */
export function boundText(key: string, value: string): string {
    try {
        if (SETTING_KINDS[key]?.type !== 'duration') {
            return value
        }
        const seconds = parseDuration(value)
        return seconds === null ? value : durationText(seconds)
    } catch {
        return value
    }
}

/** A refused save, as the server sends it with status 422 */
export interface Refusal {
    reason: string
    key: string
    min: string | null
    max: string | null
    message: string
}

/** The refusal in a response body, or null when the body is not one */
export function asRefusal(body: unknown): Refusal | null {
    if (typeof body !== 'object' || body === null) {
        return null
    }
    const b = body as Record<string, unknown>
    const text = (v: unknown) => (typeof v === 'string' ? v : null)
    const reason = text(b.reason)
    const key = text(b.key)
    const message = text(b.message)
    if (reason === null || key === null || message === null) {
        return null
    }
    return { reason, key, min: text(b.min), max: text(b.max), message }
}

/**
 * The refusal as a sentence in the page's language, naming the setting by
 * its label. Null for a reason this page does not know (a newer server)
 * or one whose values are missing: the caller shows the server's English
 * message then.
 */
export function refusalSentence(
    refusal: Refusal,
    label: string,
): string | null {
    const bound = (value: string | null) =>
        value === null ? null : boundText(refusal.key, value)
    const min = bound(refusal.min)
    const max = bound(refusal.max)
    switch (refusal.reason) {
        case 'unknown_setting':
            return __t(`Unknown setting: ${label}`)
        case 'saved_and_reset':
            return __t(`${label} is both saved and reset.`)
        case 'cannot_be_unlimited':
            return __t(`${label} cannot be unlimited.`)
        case 'not_a_duration':
            return __t(`${label}: not a duration. Example: 30m, 12h, 7d`)
        case 'out_of_range':
            if (min === null || max === null) {
                return null
            }
            return __t(`${label} must be between ${min} and ${max}.`)
        case 'not_a_whole_number':
            return __t(`${label} must be a whole number.`)
        case 'not_true_or_false':
            return __t(`${label} must be on or off.`)
        case 'unlimited_while_ticket_max_ttl':
            return __t(
                `${label} cannot be unlimited while ssh.ticket_max_ttl is set in the configuration file.`,
            )
        case 'audit_retention_below_approvals':
            if (min === null) {
                return null
            }
            return __t(
                `${label} must be at least ${min} while ticket request approvals are in force.`,
            )
        default:
            return null
    }
}

/**
 * What the page shows for a failed save. A refusal (422) becomes a
 * sentence in the page's language; a reason this page does not know shows
 * the server's English message as the page showed it before. Anything else,
 * or a body that cannot be read, goes to `fallback` untouched.
 */
export async function describeFailure(
    error: unknown,
    labels: Record<string, string>,
    fallback: (error: unknown) => Promise<string>,
): Promise<string> {
    const response = (error as { response?: unknown } | null)?.response
    if (response instanceof Response && response.status === 422) {
        let refusal: Refusal | null = null
        try {
            refusal = asRefusal(await response.clone().json())
        } catch {
            refusal = null
        }
        if (refusal !== null) {
            const label = labels[refusal.key] ?? refusal.key
            const sentence = refusalSentence(refusal, label)
            if (sentence) {
                return sentence
            }
            return `API error: ${JSON.stringify(refusal.message)}`
        }
    }
    return fallback(error)
}
