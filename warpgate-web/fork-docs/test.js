// The documentation page (src/gateway/Docs.svelte) must show static text
// shipped in the build only, never anything from the running instance
// (user names, target names, hosts, addresses, settings). These tests pin
// that from the sources: what the page and its data modules import, that
// they make no requests, and that {@html} is fed only by the bundled notes.
//
//   node --test fork-docs/test.js

import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const read = file => fs.readFileSync(path.join(root, file), 'utf8')

const page = 'src/gateway/Docs.svelte'
const sections = 'src/gateway/docs/sections.ts'
const notes = 'src/gateway/docs/protocolInfo.ts'

/** @returns {{ names: string, from: string }[]} */
function imports(source) {
    return [...source.matchAll(/^\s*import\s+(.*?)\s+from\s+'([^']+)'/gms)].map(
        ([, names, from]) => ({ names: names.replace(/\s+/g, ' '), from }),
    )
}

test('the page and its data import only static modules', () => {
    const allowed = {
        [page]: {
            'fork-i18n/lookup': '{ translateMarkdown }',
            snarkdown: 'snarkdown',
            svelte: '{ tick }',
            './docs/protocolInfo': '{ protocolInfo, topicInfo }',
            './docs/sections': '{ protocolSections, topicSections }',
        },
        // The enum of protocol kinds only, never the API client
        [sections]: { 'gateway/lib/api': '{ TargetKind }' },
        [notes]: { 'gateway/lib/api': '{ TargetKind }' },
    }
    for (const [file, modules] of Object.entries(allowed)) {
        for (const { names, from } of imports(read(file))) {
            assert.equal(
                modules[from],
                names,
                `${file} imports ${names} from ${from}`,
            )
        }
    }
})

test('nothing in them makes a request or reads stored or session data', () => {
    const forbidden = [
        /\bfetch\s*\(/,
        /\bapi\s*\./,
        /\bserverInfo\b/,
        /\bWebSocket\b/,
        /\bXMLHttpRequest\b/,
        /\b(local|session)Storage\b/,
        /\bdocument\.cookie\b/,
        // A store subscription in a component (runes are fine)
        /\$(?!props\b|effect\b|derived\b|state\b)[a-zA-Z]/,
    ]
    for (const file of [page, sections, notes]) {
        // The notes' own text may name these; the code around it may not
        const source = read(file).replace(/`(?:[^`\\]|\\.)*`/g, '``')
        for (const pattern of forbidden) {
            assert.doesNotMatch(source, pattern, `${file} matches ${pattern}`)
        }
    }
})

test('the page takes only the section to scroll to', () => {
    const source = read(page)
    const props = source.match(/interface Props \{([^}]*\{[^}]*\}[^}]*)\}/)
    assert.ok(props, 'Props not found')
    assert.equal(
        props[1]
            .replace(/\/\/.*$/gm, '')
            .replace(/\s+/g, ' ')
            .trim(),
        'params?: { section?: string }',
    )
    // The route passes no data to the page
    const app = read('src/gateway/App.svelte')
    const route = app.match(/'\/docs\/:section\?': wrap\(\{([^}]*)\}\)/)
    assert.ok(route, 'the /docs route not found')
    assert.doesNotMatch(route[1], /props/)
})

test('{@html} is fed only by the bundled notes', () => {
    const source = read(page)
    assert.deepEqual(
        [...source.matchAll(/\{@html ([^}]+)\}/g)].map(m => m[1]),
        ['section.html'],
    )
    // Every html is the bundled notes, rendered by one function
    assert.match(
        source,
        /function render\(markdown: string\): string \{\s*return snarkdown\(\s*translateMarkdown\(markdown, __t\)/,
    )
    assert.deepEqual(
        [...source.matchAll(/html: ([^\n]+)/g)].map(m => m[1]),
        [
            "render(protocolInfo[section.kind] ?? ''),",
            "render(topicInfo[section.slug] ?? ''),",
        ],
    )
    // The notes are plain text: no ${...} that could take a value in
    assert.doesNotMatch(read(notes), /\$\{/)
})
