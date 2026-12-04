// Compare the texts the build translates with the Japanese dictionary.
//
//   node fork-i18n/check.js            report, exit 1 only for broken entries
//   node fork-i18n/check.js --strict   also exit 1 for missing or unused ones
//   node fork-i18n/check.js --missing  print the missing texts as JSON
//
// A missing translation is a warning: the page shows the English text.
// An unused entry is a warning: it costs a few bytes and nothing else.
// Texts listed in kept-in-english.txt need no translation; those in
// dynamic-texts.txt count as used.
// A broken entry fails: one whose `code` spans differ from the English text's,
// or whose {0}, {1}... do not fit the English text's,
// because the page would show a wrong value or lose one (dropping a plural
// suffix such as the {1} of `item{1}` is fine).

import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
    isTranslatedFile,
    isTranslatedModule,
    placeholderProblem,
    transform,
    transformModule,
} from './preprocess.js'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const dictionaryFile = path.join(root, 'src/fork-i18n/ja.ts')
const keptFile = path.join(root, 'fork-i18n/kept-in-english.txt')
const dynamicFile = path.join(root, 'fork-i18n/dynamic-texts.txt')
// Modules of Markdown texts that a component translates line by line
const markdownModules = ['src/admin/config/targets/protocolInfo.ts']
const args = new Set(process.argv.slice(2))
const inCI = !!process.env.GITHUB_ACTIONS

/** @param {string} dir @returns {string[]} */
function components(dir) {
    return fs.readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
        const p = path.join(dir, entry.name)
        if (entry.isDirectory()) {
            return entry.name === 'node_modules' || entry.name === 'api-client'
                ? []
                : components(p)
        }
        return isTranslatedFile(p) || isTranslatedModule(p) ? [p] : []
    })
}

/** @returns {Map<string, string[]>} text -> files that use it */
export function collectTexts() {
    /** @type {Map<string, string[]>} */
    const texts = new Map()
    for (const file of components(path.join(root, 'src')).sort()) {
        const rel = path.relative(root, file)
        const source = fs.readFileSync(file, 'utf8')
        const { keys } = file.endsWith('.svelte')
            ? transform(source)
            : transformModule(source)
        for (const key of keys) {
            texts.set(key, [...(texts.get(key) ?? []), rel])
        }
    }
    return texts
}

/**
 * @param {'warning' | 'error'} level
 * @param {string} text
 * @param {string} [file]
 */
function report(level, text, file) {
    if (inCI) {
        const where = file ? ` file=warpgate-web/${file}` : ''
        console.log(`::${level}${where}::${text.replaceAll('\n', ' ')}`)
    } else {
        console.log(`${level}: ${text}${file ? ` (${file})` : ''}`)
    }
}

/** @param {string} file */
function lines(file) {
    return fs
        .readFileSync(file, 'utf8')
        .split('\n')
        .filter(line => line && !line.startsWith('#'))
}

const texts = collectTexts()
const { markdownTexts } = await import(
    pathToFileURL(path.join(root, 'src/fork-i18n/lookup.ts')).href
)
for (const file of markdownModules) {
    const source = fs.readFileSync(path.join(root, file), 'utf8')
    for (const [, body] of source.matchAll(/:\s*`((?:[^`\\]|\\.)*)`/g)) {
        for (const text of markdownTexts(body.replaceAll('\\`', '`'))) {
            texts.set(text, [...(texts.get(text) ?? []), file])
        }
    }
}
for (const text of lines(dynamicFile)) {
    texts.set(text, [...(texts.get(text) ?? []), 'fork-i18n/dynamic-texts.txt'])
}
/** @type {Record<string, string>} */
const dictionary = (await import(pathToFileURL(dictionaryFile).href)).default

const kept = new Set(lines(keptFile))

const missing = [...texts.keys()].filter(
    k => !(k in dictionary) && !kept.has(k),
)
const unused = [
    ...Object.keys(dictionary).filter(k => !texts.has(k)),
    ...[...kept].filter(k => !texts.has(k)),
]
const keptAndTranslated = Object.keys(dictionary).filter(k => kept.has(k))
/** @param {string} s */
const codeSpans = s => (s.match(/`[^`]*`/g) ?? []).sort().join(' ')
const broken = Object.entries(dictionary).flatMap(([k, v]) => {
    const problem =
        placeholderProblem(k, v) ??
        (codeSpans(k) !== codeSpans(v) ? '`code` differs' : null)
    return problem ? [{ k, v, problem }] : []
})

if (args.has('--missing')) {
    console.log(
        JSON.stringify(
            Object.fromEntries(missing.map(k => [k, texts.get(k)?.[0]])),
            null,
            1,
        ),
    )
    process.exit(0)
}

for (const k of missing) {
    report('warning', `No Japanese text for: ${k}`, texts.get(k)?.[0])
}
for (const k of unused) {
    report('warning', `Unused entry: ${k}`)
}
for (const k of keptAndTranslated) {
    report('warning', `Both translated and kept in English: ${k}`)
}
for (const { k, v, problem } of broken) {
    report('error', `${problem}: ${JSON.stringify(k)} → ${JSON.stringify(v)}`)
}

console.log(
    `${texts.size} texts, ${texts.size - missing.length} translated or kept in English, ` +
        `${missing.length} missing, ${unused.length} unused, ${broken.length} broken`,
)

if (
    broken.length ||
    (args.has('--strict') && (missing.length || unused.length))
) {
    process.exit(1)
}
