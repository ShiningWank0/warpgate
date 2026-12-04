// Pure helpers of the fork's UI translation, kept free of browser globals
// so the tests can run them under plain Node

export type Language = 'en' | 'ja'
export type Dictionary = Record<string, string>

export const LANGUAGES: { code: Language; name: string }[] = [
    { code: 'en', name: 'English' },
    { code: 'ja', name: '日本語' },
]

/**
 * The stored choice, else the browser's first language: `ja*` is Japanese,
 * anything else English
 */
export function pickLanguage(
    stored: string | null | undefined,
    browserLanguages: readonly string[],
): Language {
    if (stored === 'en' || stored === 'ja') {
        return stored
    }
    return browserLanguages[0]?.toLowerCase().startsWith('ja') ? 'ja' : 'en'
}

/**
 * The translation of an English message, or the message itself, with
 * `{0}`, `{1}`... replaced by the arguments
 */
export function translate(
    dictionary: Dictionary | undefined,
    message: string,
    args: readonly unknown[],
): string {
    const text = dictionary?.[message] ?? message
    if (!args.length) {
        return text
    }
    return text.replace(/\{(\d+)\}/g, (placeholder, index: string) => {
        const i = Number(index)
        if (i >= args.length) {
            return placeholder
        }
        // Svelte prints nothing for null and undefined
        return String(args[i] ?? '')
    })
}

// A heading or list item of a Markdown text, and its marker
const MARKDOWN_LINE = /^(#+ |\* )?(.*\S.*)$/gm

/** The texts of a Markdown text's lines, without heading and list markers */
export function markdownTexts(markdown: string): string[] {
    return [...markdown.matchAll(MARKDOWN_LINE)].map(m => (m[2] ?? '').trim())
}

/** A Markdown text with each line translated on its own */
export function translateMarkdown(
    markdown: string,
    t: (message: string) => string,
): string {
    return markdown.replace(
        MARKDOWN_LINE,
        (_, marker: string | undefined, text: string) =>
            (marker ?? '') + t(text.trim()),
    )
}
