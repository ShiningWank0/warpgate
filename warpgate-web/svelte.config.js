import sveltePreprocess from 'svelte-preprocess'
import { forkI18nPreprocess } from './fork-i18n/preprocess.js'

/** @type {import('@sveltejs/kit').Config} */
const config = {
    compilerOptions: {
        dev: true,
    },
    preprocess: [
        forkI18nPreprocess(),
        sveltePreprocess({
            sourceMap: false,
        }),
    ],
    vitePlugin: {
        prebundleSvelteLibraries: true,
    },
}

export default config
