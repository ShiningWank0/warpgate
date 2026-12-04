import { autosave } from 'common/autosave'
import { logoUrl, preloadImage } from 'common/helpers'
import { rememberAccountLanguage } from 'fork-i18n/runtime'
import { derived, writable } from 'svelte/store'
import { api, type Info } from './api'

export const serverInfo = writable<Info | undefined>(undefined)

const [openTargetsInNewTabPreference] = autosave<boolean | null>(
    'target-list:open-in-new-tab',
    null,
)

export const openTargetsInNewTab = derived(
    [openTargetsInNewTabPreference, serverInfo],
    ([$preference, $serverInfo]) => {
        switch ($serverInfo?.openTargetsInNewTab) {
            case 'ForcedOn':
                return true
            case 'ForcedOff':
                return false
            case 'DefaultOff':
                return $preference ?? false
            default:
                return $preference ?? true
        }
    },
)

export const openTargetsInNewTabForced = derived(
    serverInfo,
    $serverInfo =>
        $serverInfo?.openTargetsInNewTab === 'ForcedOn' ||
        $serverInfo?.openTargetsInNewTab === 'ForcedOff',
)

export function setOpenTargetsInNewTab(value: boolean): void {
    openTargetsInNewTabPreference.set(value)
}

/**
 * Loads `GET /info`. When the signed-in account chose another language than
 * the page shows, the page loads again in that language, unless the caller
 * passes `deferLanguageReload` and loads a new page itself; the result says
 * whether one is needed.
 */
export async function reloadServerInfo(options?: {
    deferLanguageReload?: boolean
}): Promise<boolean> {
    const info = await api.getInfo()
    const languageChanged = rememberAccountLanguage(info.uiLanguage)
    if (languageChanged && !options?.deferLanguageReload) {
        location.reload()
        await new Promise(() => undefined)
    }
    if (info.logoEtag) {
        await preloadImage(logoUrl(info.logoEtag))
    }
    serverInfo.set(info)
    return languageChanged
}
