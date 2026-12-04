<script lang="ts">
    import { faLanguage } from '@fortawesome/free-solid-svg-icons'
    import { api } from 'gateway/lib/api'
    import { serverInfo } from 'gateway/lib/store'
    import { get } from 'svelte/store'
    import Fa from 'svelte-fa'
    import { LANGUAGES, type Language } from './lookup'
    import { __t, language, setLanguage } from './runtime'

    let busy = $state(false)
    let failed = $state(false)

    async function change(event: Event) {
        const select = event.currentTarget as HTMLSelectElement
        const next = select.value as Language
        if (next === language) {
            return
        }
        failed = false
        // A signed-in user's choice is saved to their account first; before
        // sign-in, and for a ticket, it is kept in this browser only
        const info = get(serverInfo)
        if (info?.username && !info.authorizedViaTicket) {
            busy = true
            try {
                await api.setMyUiLanguage({
                    uiLanguageRequest: { language: next },
                })
            } catch {
                // Not saved: the page stays in its language
                select.value = language
                failed = true
                return
            } finally {
                busy = false
            }
        }
        setLanguage(next)
    }
</script>

<label class="fork-language-switcher">
    <Fa icon={faLanguage} />
    <span class="visually-hidden">Language / 言語</span>
    <select value={language} onchange={change} disabled={busy}>
        {#each LANGUAGES as l (l.code)}
            <option value={l.code} lang={l.code}>{l.name}</option>
        {/each}
    </select>
</label>
{#if failed}
    <!-- The build does not rewrite this folder's files, so the lookup is explicit -->
    <span class="text-danger" role="alert">
        {__t('Could not save the language')}
    </span>
{/if}

<style>
    .fork-language-switcher {
        display: inline-flex;
        align-items: center;
        gap: 0.35rem;
        opacity: 0.75;
    }

    select {
        background: transparent;
        color: inherit;
        border: none;
        padding: 0;
        font: inherit;
        cursor: pointer;
    }
</style>
