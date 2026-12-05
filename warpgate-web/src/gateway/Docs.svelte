<script lang="ts">
    // Fork: the documentation page. Static text shipped in the build only:
    // it reads nothing from the running instance or its API, so it can show
    // no private information (pinned by fork-docs/test.js).
    import { translateMarkdown } from 'fork-i18n/lookup'
    import snarkdown from 'snarkdown'
    import { tick } from 'svelte'
    import { protocolInfo } from './docs/protocolInfo'
    import { protocolSections } from './docs/sections'

    interface Props {
        // From the address #/docs/<section>; used only to scroll
        params?: { section?: string }
    }

    const { params }: Props = $props()

    // The protocol notes' own headings sit below each section's heading
    const sections = protocolSections.map(section => ({
        ...section,
        html: snarkdown(
            translateMarkdown(protocolInfo[section.kind] ?? '', __t).replace(
                /^## /gm,
                '### ',
            ),
        ),
    }))

    $effect(() => {
        const wanted = sections.find(s => s.slug === params?.section)
        if (wanted) {
            tick().then(() =>
                document
                    .getElementById(`docs-${wanted.slug}`)
                    ?.scrollIntoView(),
            )
        }
    })
</script>

<div class="page-summary-bar">
    <h1>Documentation</h1>
</div>

<nav class="d-flex flex-wrap gap-3 mb-4" aria-label="Protocols">
    {#each sections as section (section.slug)}
        <a href="#/docs/{section.slug}">{section.title}</a>
    {/each}
</nav>

{#each sections as section (section.slug)}
    <section id="docs-{section.slug}" class="docs-section mb-5">
        <h2>{section.title}</h2>
        <div class="docs-body">{@html section.html}</div>
    </section>
{/each}

<style lang="scss">
    .docs-section {
        scroll-margin-top: 1rem;
    }

    .docs-body {
        :global(h3) {
            font-size: 1rem;
            margin-top: 1rem;
        }

        :global(p) {
            margin-bottom: 0.5rem;
        }

        :global(ul) {
            padding-left: 1.25rem;
        }
    }
</style>
