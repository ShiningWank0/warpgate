<script lang="ts">
    import { faLanguage } from '@fortawesome/free-solid-svg-icons'
    import Fa from 'svelte-fa'
    import { LANGUAGES, type Language } from './lookup'
    import { language, setLanguage } from './runtime'

    function change(event: Event) {
        const next = (event.currentTarget as HTMLSelectElement)
            .value as Language
        if (next !== language) {
            setLanguage(next)
        }
    }
</script>

<label class="fork-language-switcher">
    <Fa icon={faLanguage} />
    <span class="visually-hidden">Language / 言語</span>
    <select value={language} onchange={change}>
        {#each LANGUAGES as l (l.code)}
            <option value={l.code} lang={l.code}>{l.name}</option>
        {/each}
    </select>
</label>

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
