// The build adds `import { __t } from 'fork-i18n/runtime'` to every file
// that uses __t (fork-i18n/preprocess.js), so the few upstream files that
// call it directly do not need an import line of their own
declare function __t(message: string, ...args: unknown[]): string
