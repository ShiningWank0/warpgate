// Build-time translation pass for the fork's Japanese UI.
//
// The components stay in English, exactly as upstream writes them. This
// Svelte markup preprocessor rewrites a copy of each component at build time:
// static text and the user-visible static attributes become lookups,
// `{__t("English text")}`, keyed by the English text itself. English is the
// source and the fallback; the dictionaries live in src/fork-i18n/.
//
// What it rewrites:
// - a run of text and `{expressions}` that contains words becomes one message,
//   the expressions turn into numbered placeholders:
//   `Delete {user.name}?` -> `{__t("Delete {0}?", user.name)}`
// - string literals that an `{expression}` puts straight into the page:
//   `{open ? 'Hide' : 'Show'}` -> `{open ? __t('Hide') : __t('Show')}`
// - the attributes in TRANSLATABLE_ATTRIBUTES, static or with expressions
// - an explicit `__t(...)` in an upstream file (the few texts built in code):
//   its import is added, and a template literal argument becomes a message
// - in scripts (components and .ts modules): the message of `confirm(...)` and
//   `alert(...)` when it is a string or a template literal, and string values
//   that start with a capital letter of the object properties in
//   SCRIPT_PROPERTIES, such as `{ title: 'Targets' }` in a sidebar or
//   `{ label: 'Protocol' }` in a table's columns (in .ts modules, values of
//   any case: `{ label: 'minutes' }`)
//
// It leaves alone: <code>, <pre>, <kbd>, <samp>, <textarea>, <style>,
// <script> contents other than the above, and text without letters, except
// a lone `.`, `,`, `?` or `).` that ends or splits a sentence.
// Lines are kept where they were, so line numbers in errors stay right.

import { parse } from 'svelte/compiler'

export const RUNTIME_MODULE = 'fork-i18n/runtime'
export const FUNCTION_NAME = '__t'

/** Attributes and component props whose static text users read */
export const TRANSLATABLE_ATTRIBUTES = new Set([
    'alt',
    'aria-label',
    'bodyTitle',
    'description',
    'hint',
    'inlineLabel',
    'label',
    'message',
    'passwordPlaceholder',
    'placeholder',
    'subtitle',
    'title',
])

const SKIPPED_ELEMENTS = new Set([
    'code',
    'kbd',
    'pre',
    'samp',
    'script',
    'style',
    'textarea',
    'title',
])

const DIALOG_FUNCTIONS = new Set(['alert', 'confirm'])

/** Object properties whose capitalised string values users read */
export const SCRIPT_PROPERTIES = new Set([
    'description',
    'label',
    'text',
    'title',
])
const CAPITALISED = /^\p{Lu}/u

const HAS_LETTERS = /\p{L}{2}/u
// Punctuation left alone after an inline element, which Japanese writes
// differently: `in <em>Config</em>.`
const SENTENCE_PUNCTUATION = new Set(['.', ',', '?', ').'])
// HTML collapses these, but not &nbsp;
const HTML_WHITESPACE = /[ \t\n\r\f]+/g

/**
 * @param {string} text
 * @returns {string}
 */
export function normalizeText(text) {
    return text.replace(HTML_WHITESPACE, ' ').trim()
}

/**
 * Replace everything but line breaks with spaces, so offsets stay valid
 * @param {string} text
 */
function blank(text) {
    return text.replace(/[^\n]/g, ' ')
}

/**
 * Blank out <script> and <style> bodies: the parser does not need them,
 * and SCSS would not parse as CSS
 * @param {string} source
 */
function blankScriptsAndStyles(source) {
    return source.replace(
        /(<(script|style)\b[^>]*>)([\s\S]*?)(<\/\2\s*>)/g,
        (_m, open, _tag, body, close) => open + blank(body) + close,
    )
}

/**
 * Newlines to add after `text` so it spans as many lines as `replaced`
 * @param {string} replaced
 * @param {string} text
 */
function keptNewlines(replaced, text) {
    const count = (/** @type {string} */ t) => (t.match(/\n/g) ?? []).length
    return '\n'.repeat(Math.max(0, count(replaced) - count(text)))
}

/**
 * @typedef {{ start: number, end: number, text: string }} Edit
 * @typedef {{ type: string, start: number, end: number, [k: string]: any }} Node
 */

/**
 * Apply non-overlapping edits to a slice of the source
 * @param {string} source
 * @param {number} from
 * @param {number} to
 * @param {Edit[]} edits
 */
function applyEdits(source, from, to, edits) {
    let out = ''
    let pos = from
    for (const e of [...edits].sort((a, b) => a.start - b.start)) {
        if (e.start < pos || e.end > to) {
            continue
        }
        out += source.slice(pos, e.start) + e.text
        pos = e.end
    }
    return out + source.slice(pos, to)
}

/**
 * Edits for the string and template literals an expression yields as its
 * value: `'Hide'` -> `__t("Hide")`, `` `Give ${x} a role` `` ->
 * `__t("Give {0} a role", x)`
 * @param {string} source
 * @param {Node} expr
 * @param {Set<string>} keys
 * @returns {Edit[]}
 */
function literalEdits(source, expr, keys) {
    if (!expr) {
        return []
    }
    switch (expr.type) {
        case 'Literal': {
            if (
                typeof expr.value !== 'string' ||
                !HAS_LETTERS.test(expr.value)
            ) {
                return []
            }
            const key = normalizeText(expr.value)
            keys.add(key)
            return [
                {
                    start: expr.start,
                    end: expr.end,
                    text: `${FUNCTION_NAME}(${JSON.stringify(key)})`,
                },
            ]
        }
        case 'TemplateLiteral': {
            let key = ''
            /** @type {string[]} */
            const args = []
            expr.quasis.forEach(
                /** @param {any} q @param {number} i */ (q, i) => {
                    key += q.value.cooked ?? q.value.raw
                    if (i < expr.expressions.length) {
                        key += `{${args.length}}`
                        args.push(
                            expressionSource(source, expr.expressions[i], keys),
                        )
                    }
                },
            )
            key = normalizeText(key)
            if (!HAS_LETTERS.test(key.replace(/\{\d+\}/g, ''))) {
                return []
            }
            keys.add(key)
            const text = `${FUNCTION_NAME}(${[JSON.stringify(key), ...args].join(', ')})`
            return [
                {
                    start: expr.start,
                    end: expr.end,
                    text:
                        text +
                        keptNewlines(source.slice(expr.start, expr.end), text),
                },
            ]
        }
        case 'CallExpression':
            return explicitCallEdits(source, expr, keys)
        case 'ConditionalExpression':
            return [
                ...literalEdits(source, expr.consequent, keys),
                ...literalEdits(source, expr.alternate, keys),
            ]
        case 'LogicalExpression':
            return expr.operator === '&&'
                ? literalEdits(source, expr.right, keys)
                : [
                      ...literalEdits(source, expr.left, keys),
                      ...literalEdits(source, expr.right, keys),
                  ]
        default:
            return []
    }
}

/**
 * An explicit `__t(...)` written in a component or module: its text is
 * collected, and a template literal becomes a message with placeholders,
 * `` __t(`Max ${n} items`) `` -> `__t("Max {0} items", n)`
 * @param {string} source
 * @param {Node} call
 * @param {Set<string>} keys
 * @returns {Edit[]}
 */
function explicitCallEdits(source, call, keys) {
    if (
        call.callee?.type !== 'Identifier' ||
        call.callee.name !== FUNCTION_NAME ||
        call.arguments.length !== 1
    ) {
        return []
    }
    const [arg] = call.arguments
    if (arg.type === 'Literal' && typeof arg.value === 'string') {
        keys.add(arg.value)
        return []
    }
    if (arg.type !== 'TemplateLiteral') {
        return []
    }
    return literalEdits(source, arg, keys).map(e => ({
        ...e,
        start: call.start,
        end: call.end,
        text: e.text + keptNewlines(source.slice(call.start, call.end), e.text),
    }))
}

/**
 * The source of an expression, with its own string literals translated
 * @param {string} source
 * @param {Node} expr
 * @param {Set<string>} keys
 */
function expressionSource(source, expr, keys) {
    return applyEdits(
        source,
        expr.start,
        expr.end,
        literalEdits(source, expr, keys),
    )
}

/**
 * A message and its arguments from a mix of text and expressions
 * @param {string} source
 * @param {Node[]} parts Text and ExpressionTag nodes
 * @param {Set<string>} keys
 */
function message(source, parts, keys) {
    let key = ''
    /** @type {string[]} */
    const args = []
    for (const part of parts) {
        if (part.type === 'Text') {
            key += part.data
        } else {
            key += `{${args.length}}`
            args.push(expressionSource(source, part.expression, keys))
        }
    }
    key = normalizeText(key)
    keys.add(key)
    return `${FUNCTION_NAME}(${[JSON.stringify(key), ...args].join(', ')})`
}

/**
 * @param {Node[]} parts
 */
function hasWords(parts) {
    return parts.some(p => p.type === 'Text' && HAS_LETTERS.test(p.data))
}

/**
 * @param {Node[]} parts
 */
function isSentencePunctuation(parts) {
    return (
        parts.length === 1 &&
        parts[0]?.type === 'Text' &&
        SENTENCE_PUNCTUATION.has(normalizeText(parts[0].data))
    )
}

/**
 * @param {string} source
 * @param {Node[]} run consecutive Text and ExpressionTag nodes
 * @param {Set<string>} keys
 * @param {Edit[]} edits
 */
function translateRun(source, run, keys, edits) {
    if (!hasWords(run) && !isSentencePunctuation(run)) {
        for (const node of run) {
            if (node.type === 'ExpressionTag') {
                edits.push(...literalEdits(source, node.expression, keys))
            }
        }
        return
    }
    // Keep the whitespace around the run as it was
    const first = run[0]
    const last = run[run.length - 1]
    let start = first.start
    let end = last.end
    if (first.type === 'Text') {
        start += first.raw.length - first.raw.trimStart().length
    }
    if (last.type === 'Text') {
        end -= last.raw.length - last.raw.trimEnd().length
    }
    const text = message(source, run, keys)
    edits.push({
        start,
        end,
        text: `{${text}${keptNewlines(source.slice(start, end), text)}}`,
    })
}

/**
 * @param {string} source
 * @param {Node} attribute
 * @param {Set<string>} keys
 * @param {Edit[]} edits
 */
function translateAttribute(source, attribute, keys, edits) {
    if (
        attribute.type !== 'Attribute' ||
        !TRANSLATABLE_ATTRIBUTES.has(attribute.name)
    ) {
        return
    }
    const value = attribute.value
    if (value === true) {
        return
    }
    if (!Array.isArray(value)) {
        // name={expression}
        edits.push(...literalEdits(source, value.expression, keys))
        return
    }
    if (!hasWords(value)) {
        for (const part of value) {
            if (part.type === 'ExpressionTag') {
                edits.push(...literalEdits(source, part.expression, keys))
            }
        }
        return
    }
    const text = message(source, value, keys)
    const replaced = source.slice(attribute.start, attribute.end)
    edits.push({
        start: attribute.start,
        end: attribute.end,
        text: `${attribute.name}={${text}${keptNewlines(replaced, text)}}`,
    })
}

/**
 * @param {string} source
 * @param {Node} fragment
 * @param {Set<string>} keys
 * @param {Edit[]} edits
 */
function walkFragment(source, fragment, keys, edits) {
    /** @type {Node[]} */
    let run = []
    const flush = () => {
        if (run.length) {
            translateRun(source, run, keys, edits)
        }
        run = []
    }
    for (const node of fragment.nodes) {
        if (node.type === 'Text' || node.type === 'ExpressionTag') {
            run.push(node)
            continue
        }
        flush()
        walkNode(source, node, keys, edits)
    }
    flush()
}

/**
 * @param {string} source
 * @param {Node} node
 * @param {Set<string>} keys
 * @param {Edit[]} edits
 */
function walkNode(source, node, keys, edits) {
    if (node.type === 'RegularElement' && SKIPPED_ELEMENTS.has(node.name)) {
        return
    }
    for (const attribute of node.attributes ?? []) {
        translateAttribute(source, attribute, keys, edits)
    }
    for (const [prop, child] of Object.entries(node)) {
        if (prop === 'attributes' || !child || typeof child !== 'object') {
            continue
        }
        if (child.type === 'Fragment') {
            walkFragment(source, child, keys, edits)
        }
    }
}

/**
 * @param {Node} expr
 * @returns {boolean}
 */
function isCapitalisedText(expr) {
    switch (expr?.type) {
        case 'Literal':
            return (
                typeof expr.value === 'string' && CAPITALISED.test(expr.value)
            )
        case 'ConditionalExpression':
            return (
                isCapitalisedText(expr.consequent) ||
                isCapitalisedText(expr.alternate)
            )
        default:
            return false
    }
}

/**
 * Translate what users read in a script: alert() and confirm() messages,
 * explicit __t() calls, and the values of SCRIPT_PROPERTIES (capitalised
 * ones only, unless `anyCase`)
 * @param {string} source
 * @param {any} program
 * @param {Set<string>} keys
 * @param {Edit[]} edits
 * @param {boolean} [anyCase]
 */
function translateScript(source, program, keys, edits, anyCase = false) {
    if (!program) {
        return
    }
    /** @param {any} node */
    const visit = node => {
        if (!node || typeof node !== 'object') {
            return
        }
        if (Array.isArray(node)) {
            node.forEach(visit)
            return
        }
        if (
            node.type === 'CallExpression' &&
            node.callee?.type === 'Identifier' &&
            DIALOG_FUNCTIONS.has(node.callee.name) &&
            node.arguments.length === 1
        ) {
            edits.push(...literalEdits(source, node.arguments[0], keys))
            return
        }
        if (
            node.type === 'CallExpression' &&
            node.callee?.type === 'Identifier' &&
            node.callee.name === FUNCTION_NAME
        ) {
            edits.push(...explicitCallEdits(source, node, keys))
            return
        }
        if (
            node.type === 'Property' &&
            !node.computed &&
            SCRIPT_PROPERTIES.has(node.key?.name ?? node.key?.value) &&
            (anyCase
                ? node.value?.type === 'Literal' &&
                  typeof node.value.value === 'string'
                : isCapitalisedText(node.value))
        ) {
            edits.push(...literalEdits(source, node.value, keys))
            return
        }
        for (const [k, v] of Object.entries(node)) {
            if (k !== 'parent' && k !== 'loc' && typeof v === 'object') {
                visit(v)
            }
        }
    }
    visit(program)
}

/** @param {string} source */
function usesTranslation(source) {
    return new RegExp(`\\b${FUNCTION_NAME}\\(`).test(source)
}

/** @param {string} source */
function importsTranslation(source) {
    return source.includes(`from '${RUNTIME_MODULE}'`)
}

/**
 * Parse with the scripts intact when possible, for the dialog pass
 * @param {string} source
 */
function parseComponent(source) {
    const blankedStyles = source.replace(
        /(<style\b[^>]*>)([\s\S]*?)(<\/style\s*>)/g,
        (_m, open, body, close) => open + blank(body) + close,
    )
    try {
        return parse(blankedStyles, { modern: true })
    } catch {
        return parse(blankScriptsAndStyles(source), { modern: true })
    }
}

/**
 * Rewrite one component. Returns the new source and the messages found
 * @param {string} source
 * @returns {{ code: string, keys: Set<string> }}
 */
export function transform(source) {
    /** @type {Set<string>} */
    const keys = new Set()
    /** @type {Edit[]} */
    const edits = []
    const ast = /** @type {any} */ (parseComponent(source))
    walkFragment(source, ast.fragment, keys, edits)
    translateScript(source, ast.instance?.content, keys, edits)
    translateScript(source, ast.module?.content, keys, edits)
    if (!edits.length && !usesTranslation(source)) {
        return { code: source, keys }
    }
    if (importsTranslation(source)) {
        return { code: applyEdits(source, 0, source.length, edits), keys }
    }
    const importLine = `import { ${FUNCTION_NAME} } from '${RUNTIME_MODULE}';`
    if (ast.instance) {
        const instanceOpen = source.indexOf('>', ast.instance.start) + 1
        edits.push({ start: instanceOpen, end: instanceOpen, text: importLine })
    }
    let code = applyEdits(source, 0, source.length, edits)
    if (!ast.instance) {
        const lang = /<script\b[^>]*lang=["']ts["']/.test(source)
            ? ' lang="ts"'
            : ''
        code += `\n<script${lang}>${importLine}</script>\n`
    }
    return { code, keys }
}

/**
 * Rewrite one TypeScript module of the app (script rules only)
 * @param {string} source
 * @returns {{ code: string, keys: Set<string> }}
 */
export function transformModule(source) {
    /** @type {Set<string>} */
    const keys = new Set()
    const prefix = '<script lang="ts">'
    let program
    try {
        program = /** @type {any} */ (
            parse(`${prefix}${source}</script>`, { modern: true })
        ).instance?.content
    } catch {
        return { code: source, keys }
    }
    /** @type {Edit[]} */
    const edits = []
    translateScript(`${prefix}${source}`, program, keys, edits, true)
    if (!edits.length && !usesTranslation(source)) {
        return { code: source, keys }
    }
    const shifted = edits.map(e => ({
        start: e.start - prefix.length,
        end: e.end - prefix.length,
        text: e.text,
    }))
    const body = applyEdits(source, 0, source.length, shifted)
    // On the first line, so line numbers stay
    const code = importsTranslation(source)
        ? body
        : `import { ${FUNCTION_NAME} } from '${RUNTIME_MODULE}';${body}`
    return { code, keys }
}

/**
 * Whether a file is one of the app's own TypeScript modules
 * @param {string | undefined} filename
 */
export function isTranslatedModule(filename) {
    if (!filename) {
        return false
    }
    const f = filename.replaceAll('\\', '/').split('?')[0] ?? ''
    return (
        f.endsWith('.ts') &&
        !f.endsWith('.d.ts') &&
        f.includes('/src/') &&
        !f.includes('/node_modules/') &&
        !f.includes('/api-client/') &&
        !f.includes('/src/fork-i18n/')
    )
}

/**
 * The Vite plugin for the TypeScript modules; components go through
 * forkI18nPreprocess
 * @returns {import('vite').Plugin}
 */
export function forkI18nVitePlugin() {
    return {
        name: 'fork-i18n',
        enforce: 'pre',
        transform(code, id) {
            if (!isTranslatedModule(id)) {
                return
            }
            const result = transformModule(code)
            // Changed also when only the import was added: a module may
            // call __t with values only, which gives no texts to collect
            return result.code === code
                ? undefined
                : { code: result.code, map: null }
        },
    }
}

/**
 * Whether a file is one of the app's own components
 * @param {string | undefined} filename
 */
export function isTranslatedFile(filename) {
    if (!filename) {
        return false
    }
    const f = filename.replaceAll('\\', '/')
    return (
        f.endsWith('.svelte') &&
        f.includes('/src/') &&
        !f.includes('/node_modules/') &&
        !f.includes('/src/fork-i18n/')
    )
}

/**
 * The Svelte preprocessor
 * @returns {import('svelte/compiler').PreprocessorGroup}
 */
export function forkI18nPreprocess() {
    return {
        name: 'fork-i18n',
        markup({ content, filename }) {
            if (!isTranslatedFile(filename)) {
                return
            }
            return { code: transform(content).code }
        },
    }
}

/** @param {string} s */
function placeholders(s) {
    return new Set([...s.matchAll(/\{(\d+)\}/g)].map(m => m[1]))
}

/**
 * What is wrong with a translation's placeholders, if anything. It may drop
 * only a placeholder glued to an English word: a plural suffix, `item{1}`
 * @param {string} english
 * @param {string} translation
 */
export function placeholderProblem(english, translation) {
    const inEnglish = placeholders(english)
    const pluralSuffixes = new Set(
        [...english.matchAll(/\p{L}\{(\d+)\}/gu)].map(m => m[1]),
    )
    for (const p of placeholders(translation)) {
        if (!inEnglish.has(p)) {
            return `{${p}} is not in the English text`
        }
    }
    for (const p of inEnglish) {
        if (!placeholders(translation).has(p) && !pluralSuffixes.has(p)) {
            return `{${p}} is missing`
        }
    }
    return null
}
