// Appearance marks (fork addition) for the admin UI: every mark, loaded once
// on first use and updated in place after an edit.

import {
    applyRegion,
    cleanMark,
    type Mark,
    regionClasses,
    tintClasses,
} from 'common/appearance-marks/marks'
import { derived, get, writable } from 'svelte/store'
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

/** `$adminTint(kind, id)`: classes that tint a badge in the object's colour */
export const adminTint = derived(
    adminMarks,
    marks => (kind: MarkKind, id: string | null | undefined) =>
        id ? tintClasses(marks[kind].get(id)) : '',
)

/** `$adminRegionClass(kind, id)`: `adminRegion` for components with a `class` */
export const adminRegionClass = derived(
    adminMarks,
    marks => (kind: MarkKind, id: string | null | undefined) =>
        id ? regionClasses(marks[kind].get(id)) : '',
)

/** `use:adminRegion={[kind, id]}`: the element belongs to that object and
 * takes its colour lightly (edge strip, wash). Without a colour, nothing. */
export function adminRegion(
    node: HTMLElement,
    param: [MarkKind, string | null | undefined],
) {
    ensureAdminMarks()
    let current = param
    const unsubscribe = adminMarks.subscribe(marks => {
        const [kind, id] = current
        applyRegion(node, id ? marks[kind].get(id) : undefined)
    })
    return {
        update(next: [MarkKind, string | null | undefined]) {
            current = next
            const [kind, id] = next
            applyRegion(node, id ? get(adminMarks)[kind].get(id) : undefined)
        },
        destroy: unsubscribe,
    }
}
