// Appearance marks (fork addition) for the admin UI: every mark, loaded once
// on first use and updated in place after an edit.

import { cleanMark, type Mark } from 'common/appearance-marks/marks'
import { writable } from 'svelte/store'
import { api } from './api'

export type MarkKind = 'user' | 'role' | 'target'

type Marks = Record<MarkKind, Map<string, Mark>>

function empty(): Marks {
    return { user: new Map(), role: new Map(), target: new Map() }
}

export const adminMarks = writable<Marks>(empty())

let loading: Promise<void> | undefined

/** Loads the marks once; later calls reuse the first load */
export function ensureAdminMarks(): Promise<void> {
    loading ??= api
        .getAppearanceMarks()
        .then(all => {
            const marks = empty()
            for (const [kind, entries] of [
                ['user', all.users],
                ['role', all.roles],
                ['target', all.targets],
            ] as const) {
                for (const entry of entries) {
                    const mark = cleanMark(entry)
                    if (mark) {
                        marks[kind].set(entry.id, mark)
                    }
                }
            }
            adminMarks.set(marks)
        })
        .catch(() => {
            // Marks are decoration: without them the UI looks as it always did
            loading = undefined
        })
    return loading
}

export async function saveAdminMark(
    kind: MarkKind,
    id: string,
    mark: Mark,
): Promise<void> {
    const appearanceMarkRequest = {
        color: mark.color ?? undefined,
        icon: mark.icon ?? undefined,
    }
    const saved =
        kind === 'user'
            ? await api.setUserAppearanceMark({ id, appearanceMarkRequest })
            : kind === 'role'
              ? await api.setRoleAppearanceMark({ id, appearanceMarkRequest })
              : await api.setTargetAppearanceMark({
                    id,
                    appearanceMarkRequest,
                })
    adminMarks.update(marks => {
        const clean = cleanMark(saved)
        if (clean) {
            marks[kind].set(id, clean)
        } else {
            marks[kind].delete(id)
        }
        return marks
    })
}
