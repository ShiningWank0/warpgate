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
