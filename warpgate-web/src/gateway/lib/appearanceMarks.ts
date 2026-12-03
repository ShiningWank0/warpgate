// Appearance marks (fork addition) for the signed-in user: their own mark and
// the marks of the targets they can see. Loaded once on first use.

import {
    applyRegion,
    cleanMark,
    type Mark,
} from 'common/appearance-marks/marks'
import { get, writable } from 'svelte/store'
import { api } from './api'

interface Marks {
    self?: Mark
    byTargetId: Map<string, Mark>
    byTargetName: Map<string, Mark>
}

export const myMarks = writable<Marks>({
    byTargetId: new Map(),
    byTargetName: new Map(),
})

let loading: Promise<void> | undefined

export function ensureMyMarks(): Promise<void> {
    loading ??= api
        .getAppearanceMarks()
        .then(all => {
            const marks: Marks = {
                self: cleanMark(all.user),
                byTargetId: new Map(),
                byTargetName: new Map(),
            }
            for (const target of all.targets) {
                const mark = cleanMark(target)
                if (mark) {
                    marks.byTargetId.set(target.id, mark)
                    marks.byTargetName.set(target.name, mark)
                }
            }
            myMarks.set(marks)
        })
        .catch(() => {
            // Marks are decoration: without them the UI looks as it always did
            loading = undefined
        })
    return loading
}

/** `use:targetRegion={targetName}`: the element belongs to that target and
 * takes its colour lightly. Without a colour, nothing changes. */
export function targetRegion(
    node: HTMLElement,
    name: string | null | undefined,
) {
    ensureMyMarks()
    let current = name
    const unsubscribe = myMarks.subscribe(marks => {
        applyRegion(node, current ? marks.byTargetName.get(current) : undefined)
    })
    return {
        update(next: string | null | undefined) {
            current = next
            applyRegion(
                node,
                next ? get(myMarks).byTargetName.get(next) : undefined,
            )
        },
        destroy: unsubscribe,
    }
}
