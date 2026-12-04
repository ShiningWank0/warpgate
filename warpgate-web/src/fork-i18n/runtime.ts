// The fork's UI translation at run time. The build rewrites the components'
// English texts into calls of __t (see fork-i18n/preprocess.js); this module
// loads the chosen language's dictionary before any component runs, and
// only when that language is not English.

import { setDefaultOptions } from 'date-fns'
import {
    type Dictionary,
    type Language,
    pickLanguage,
    translate,
} from './lookup'

const STORAGE_KEY = 'warpgate-ui-language'

function storedLanguage(): string | null {
    try {
        return localStorage.getItem(STORAGE_KEY)
    } catch {
        return null
    }
}

export const language: Language = pickLanguage(
    storedLanguage(),
    navigator.languages?.length ? navigator.languages : [navigator.language],
)

let dictionary: Dictionary | undefined

if (language === 'ja') {
    try {
        const [ja, dateLocale] = await Promise.all([
            import('./ja'),
            import('date-fns/locale/ja'),
        ])
        dictionary = ja.default
        setDefaultOptions({ locale: dateLocale.ja })
        // Warpgate's own pages, not a target's page with the embedded menu
        if (location.pathname.startsWith('/@warpgate')) {
            document.documentElement.lang = 'ja'
            // Japanese has no spaces, so the browser may break a line inside
            // a word. Menu items and buttons stay whole; headings and empty
            // states break between phrases where the browser can (Chromium),
            // into lines of even length, on a wider measure than English.
            // No line starts with 「ー」 or a small kana (a long name that
            // wraps, for example)
            const style = document.createElement('style')
            style.textContent = [
                ':lang(ja) body { line-break: strict }',
                ':lang(ja) :is(header a, .btn) { word-break: keep-all }',
                ':lang(ja) :is(h1, h2, h3, h4, h5, h6, .empty-state p) { word-break: auto-phrase; text-wrap: balance }',
                // Above the component's own rule, which may load later
                'html:lang(ja) .empty-state { width: min(100%, 36rem) }',
            ].join('\n')
            document.head.append(style)
        }
    } catch (error) {
        // The English texts are still there
        console.warn('Could not load the Japanese texts', error)
    }
}

export function __t(message: string, ...args: unknown[]): string {
    return translate(dictionary, message, args)
}

/**
 * Follow the language the signed-in account chose (from `GET /info`). The
 * choice is remembered in this browser, where the next page load picks it
 * up; returns whether this page must load again to show it. Returns false
 * when the browser cannot remember it, so a page never loads again and
 * again. Without a choice (`null`) nothing changes.
 */
export function rememberAccountLanguage(
    account: string | null | undefined,
): boolean {
    if ((account !== 'en' && account !== 'ja') || account === language) {
        return false
    }
    try {
        localStorage.setItem(STORAGE_KEY, account)
        return localStorage.getItem(STORAGE_KEY) === account
    } catch {
        return false
    }
}

/** Remember the choice and load the page again in that language */
export function setLanguage(next: Language): void {
    try {
        localStorage.setItem(STORAGE_KEY, next)
    } catch {
        // Without storage the choice lasts for nothing; the browser's language stays
    }
    location.reload()
}
