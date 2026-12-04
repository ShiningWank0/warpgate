// Tests of the fork's UI translation: node --test fork-i18n/

import assert from 'node:assert/strict'
import { test } from 'node:test'
import { compile } from 'svelte/compiler'
import {
    markdownTexts,
    pickLanguage,
    translate,
    translateMarkdown,
} from '../src/fork-i18n/lookup.ts'
import {
    forkI18nVitePlugin,
    isTranslatedFile,
    isTranslatedModule,
    placeholderProblem,
    transform,
    transformModule,
} from './preprocess.js'

/** @param {string} source */
const keysOf = source => [...transform(source).keys]

test('static text becomes a lookup, whitespace around it stays', () => {
    const { code, keys } = transform('<p>\n    Hello   world\n</p>')
    assert.deepEqual([...keys], ['Hello world'])
    assert.match(code, /<p>\n {4}\{__t\("Hello world"\)\}\n<\/p>/)
})

test('text with expressions becomes one message with placeholders', () => {
    const { code, keys } = transform(
        '<script lang="ts">let n = 1; let u = {name: "x"}</script>\n<p>Delete {u.name} and {n} more?</p>',
    )
    assert.deepEqual([...keys], ['Delete {0} and {1} more?'])
    assert.match(code, /\{__t\("Delete \{0\} and \{1\} more\?", u\.name, n\)\}/)
})

test('the import goes into the instance script, or a new one', () => {
    assert.match(
        transform('<script lang="ts">\nlet a = 1\n</script>\n<b>Hi there</b>')
            .code,
        /^<script lang="ts">import \{ __t \} from 'fork-i18n\/runtime';\n/,
    )
    assert.match(
        transform('<b>Hi there</b>').code,
        /<script>import \{ __t \} from 'fork-i18n\/runtime';<\/script>\n$/,
    )
    assert.equal(transform('<b>{x}</b>').code, '<b>{x}</b>')
})

test('code, pre, kbd, textarea, styles and text without words stay', () => {
    assert.deepEqual(
        keysOf(
            '<code>ssh user@host</code><pre>a b</pre><kbd>Ctrl C</kbd><textarea>Some text</textarea><span>&middot; / 42</span><style>p { color: red }</style>',
        ),
        [],
    )
})

test('&nbsp; is kept, other whitespace collapses', () => {
    assert.deepEqual(keysOf('<p>Cost:&nbsp;5\n\tunits</p>'), ['Cost: 5 units'])
})

test('listed attributes are translated, others are not', () => {
    const { code, keys } = transform(
        '<input placeholder="Search users" class="Big Box" title="Find {who}">',
    )
    assert.deepEqual([...keys], ['Search users', 'Find {0}'])
    assert.match(code, /placeholder=\{__t\("Search users"\)\}/)
    assert.match(code, /title=\{__t\("Find \{0\}", who\)\}/)
    assert.match(code, /class="Big Box"/)
})

test('string literals put into the page are translated', () => {
    const { code, keys } = transform(
        "<button>{open ? 'Hide' : 'Show'}</button><i>{name || 'Unknown user'}</i><s title={busy && 'Working'}></s>",
    )
    assert.deepEqual([...keys], ['Hide', 'Show', 'Unknown user', 'Working'])
    assert.match(code, /open \? __t\("Hide"\) : __t\("Show"\)/)
    assert.match(code, /name \|\| __t\("Unknown user"\)/)
    assert.match(code, /busy && __t\("Working"\)/)
})

test('a literal inside a message argument is translated too', () => {
    const { code } = transform("<p>Status: {ok ? 'Healthy' : 'Broken'}</p>")
    assert.match(
        code,
        /__t\("Status: \{0\}", ok \? __t\("Healthy"\) : __t\("Broken"\)\)/,
    )
})

test('alert, confirm and display properties in scripts are translated', () => {
    const source = `<script lang="ts">
    const columns = [{ id: 'name', label: 'Name' }, { id: 'x', label: 'lower' }]
    const sidebar = [{ title: 'Targets', href: '/t' }]
    const mode: string = 'Plain'
    function del(name: string) {
        if (confirm(\`Delete user \${name}?\`)) alert('Deleted')
    }
</script>`
    const { code, keys } = transform(source)
    assert.deepEqual([...keys].sort(), [
        'Delete user {0}?',
        'Deleted',
        'Name',
        'Targets',
    ])
    assert.match(code, /confirm\(__t\("Delete user \{0\}\?", name\)\)/)
    assert.match(code, /label: __t\("Name"\)/)
    assert.match(code, /label: 'lower'/)
    assert.match(code, /const mode: string = 'Plain'/)
})

test('line numbers do not move', () => {
    const source = `<script lang="ts">
    let n = $state(0)
</script>

<p>
    You have {n}
    new
    messages
</p>
<Thing
    label="A long
    label"
/>
<p>{fmt(
    n,
)} days left</p>`
    const { code } = transform(source)
    assert.equal(code.split('\n').length, source.split('\n').length)
})

test('the output compiles', () => {
    const { code } = transform(
        "<script>let n = 0; let ok = true</script><p title=\"Count {n}\">Clicked {n} times, {ok ? 'fine' : 'Bad'}</p>",
    )
    assert.doesNotThrow(() => compile(code, { generate: 'client' }))
})

test('TypeScript modules: display properties only, import on line one', () => {
    const source =
        "export const P = [\n    { key: 'a', label: 'Create' },\n]\nexport const id: string = 'Create'\n"
    const { code, keys } = transformModule(source)
    assert.deepEqual([...keys], ['Create'])
    assert.equal(code.split('\n').length, source.split('\n').length)
    assert.match(code, /^import \{ __t \} from 'fork-i18n\/runtime';export/)
    assert.match(code, /id: string = 'Create'/)
    assert.equal(
        transformModule('export const x = 1\n').code,
        'export const x = 1\n',
    )
})

test('only the app sources are rewritten', () => {
    assert.ok(isTranslatedFile('/w/warpgate-web/src/admin/App.svelte'))
    assert.ok(
        !isTranslatedFile(
            '/w/warpgate-web/src/fork-i18n/LanguageSwitcher.svelte',
        ),
    )
    assert.ok(
        !isTranslatedFile(
            '/w/node_modules/@sveltestrap/sveltestrap/src/Modal.svelte',
        ),
    )
    assert.ok(isTranslatedModule('/w/warpgate-web/src/admin/lib/store.ts'))
    assert.ok(
        !isTranslatedModule(
            '/w/warpgate-web/src/admin/lib/api-client/dist/index.ts',
        ),
    )
    assert.ok(!isTranslatedModule('/w/warpgate-web/src/vite-env.d.ts'))
    assert.ok(!isTranslatedModule('/w/warpgate-web/src/fork-i18n/runtime.ts'))
})

test('translate: lookup, fallback and placeholders', () => {
    const ja = {
        'Delete {0}?': '{0} を削除しますか？',
        '{0} item{1}': '{0} 件',
    }
    assert.equal(translate(ja, 'Delete {0}?', ['x']), 'x を削除しますか？')
    assert.equal(translate(ja, '{0} item{1}', [3, 's']), '3 件')
    assert.equal(translate(ja, 'Missing {0}', [null]), 'Missing ')
    assert.equal(translate(undefined, 'Save', []), 'Save')
    assert.equal(translate(ja, 'Odd {1}', ['a']), 'Odd {1}')
})

test('data is never translated, even when it reads like a UI word', () => {
    const ja = {
        Settings: '設定',
        Admin: '管理者',
        'Delete {0}?': '{0} を削除しますか？',
        Unknown: '不明',
    }
    const __t = (/** @type {string} */ m, /** @type {unknown[]} */ ...a) =>
        translate(ja, m, a)
    const target = { name: 'Settings', description: 'Admin' }

    // A value on its own is left as it is
    for (const source of [
        '<td>{target.name}</td>',
        '<span title={target.description}>{target.name}</span>',
        '<GatewayName name={target.name} />',
    ]) {
        const { code, keys } = transform(source)
        assert.equal(code, source)
        assert.deepEqual([...keys], [])
    }

    // Next to a fallback text, only the text is looked up
    const fallback = transform("<b>{target.name || 'Unknown'}</b>").code
    assert.match(fallback, /\{target\.name \|\| __t\("Unknown"\)\}/)

    // A value placed into a message goes in as it is, after the lookup
    const { code } = transform('<p>Delete {target.name}?</p>')
    const call = code.match(/__t\(.*\)(?=\}<\/p>)/)?.[0]
    assert.equal(call, '__t("Delete {0}?", target.name)')
    const run = (/** @type {unknown} */ value) =>
        new Function('__t', 'target', `return ${call}`)(__t, { name: value })
    assert.equal(run(target.name), 'Settings を削除しますか？')
    assert.equal(run('Admin'), 'Admin を削除しますか？')
    // ...and is not read as a placeholder either
    assert.equal(run('{0}'), '{0} を削除しますか？')
})

test('pickLanguage: stored choice first, then the browser', () => {
    assert.equal(pickLanguage('en', ['ja-JP']), 'en')
    assert.equal(pickLanguage('ja', ['en-US']), 'ja')
    assert.equal(pickLanguage(null, ['ja-JP', 'en']), 'ja')
    assert.equal(pickLanguage(null, ['JA']), 'ja')
    assert.equal(pickLanguage('fr', ['en-GB', 'ja']), 'en')
    assert.equal(pickLanguage(undefined, []), 'en')
})

test('placeholderProblem: only plural suffixes may be dropped', () => {
    assert.equal(
        placeholderProblem('Delete {0}?', '{0} を削除しますか？'),
        null,
    )
    assert.equal(placeholderProblem('{0} item{1}', '{0} 件'), null)
    assert.equal(
        placeholderProblem('Access to {0} as {1}', '{0} にアクセス'),
        '{1} is missing',
    )
    assert.equal(
        placeholderProblem('Save', '{0} を保存'),
        '{0} is not in the English text',
    )
})

test('template literals in values become messages', () => {
    const { code, keys } = transform(
        // biome-ignore lint/suspicious/noTemplateCurlyInString: component source
        "<Empty hint={`Ask an admin to give ${user ?? 'your account'} a role`} /><p>{`${n} rows`}</p><i>{`${a}-${b}`}</i>",
    )
    assert.deepEqual(
        [...keys].sort(),
        ['Ask an admin to give {0} a role', 'your account', '{0} rows'].sort(),
    )
    assert.match(
        code,
        /hint=\{__t\("Ask an admin to give \{0\} a role", user \?\? __t\("your account"\)\)\}/,
    )
    assert.match(code, /<i>\{`\$\{a\}-\$\{b\}`\}<\/i>/)
})

test('explicit __t calls: text collected, template made a message, import added', () => {
    const source = `<script lang="ts">
    let n = 3
    let msg = __t(
        \`At most \${n} items.\`,
    )
    let off = __t('Off')
</script>
<p>{__t(state)}</p>`
    const { code, keys } = transform(source)
    assert.deepEqual([...keys].sort(), ['At most {0} items.', 'Off'])
    assert.match(code, /let msg = __t\("At most \{0\} items\.", n\)\n\n/)
    assert.match(code, /^<script lang="ts">import \{ __t \}/)
    assert.equal(code.split('\n').length, source.split('\n').length)
    // A module that already imports it gets no second import
    const imported =
        "import { __t } from 'fork-i18n/runtime'\nexport const x = __t('Off')\n"
    assert.equal(transformModule(imported).code, imported)
})

test('the Vite plugin adds the import to a module that calls __t with values only', () => {
    const plugin = forkI18nVitePlugin()
    const source = 'export const label = (v: string) => __t(v)\n'
    const result = plugin.transform(source, '/w/src/common/labels.ts')
    assert.ok(result)
    assert.match(result.code, /^import \{ __t \} from 'fork-i18n\/runtime';/)
    assert.equal(
        plugin.transform('export const x = 1\n', '/w/src/a.ts'),
        undefined,
    )
})

test('TypeScript modules: display properties of any case', () => {
    const { keys } = transformModule(
        "const M = { label: 'minutes', seconds: 60 }\nconst K = { key: 'minutes' }\n",
    )
    assert.deepEqual([...keys], ['minutes'])
})

test('Markdown: each heading and list item is a text, markers stay', () => {
    const md = '\n## Client side\n\n* Uses `TLS`.\n* Ticket\n'
    assert.deepEqual(markdownTexts(md), [
        'Client side',
        'Uses `TLS`.',
        'Ticket',
    ])
    const ja = { 'Client side': 'クライアント側', Ticket: 'チケット' }
    assert.equal(
        translateMarkdown(md, m => translate(ja, m, [])),
        '\n## クライアント側\n\n* Uses `TLS`.\n* チケット\n',
    )
})
