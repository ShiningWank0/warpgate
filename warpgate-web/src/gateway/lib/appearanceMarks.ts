// Appearance marks (fork addition) for the signed-in user: their own mark and
// the marks of the targets they can see. Loaded once on first use.

import { cleanMark, type Mark } from 'common/appearance-marks/marks'
import { writable } from 'svelte/store'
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
