<script lang="ts">
    // A recording encrypted to the owner's keys. Warpgate cannot read it:
    // it is offered for download only, and while it runs, live from now.
    import { type Recording, RecordingKind } from 'admin/lib/api'
    import LiveDesktopFromJoin from 'admin/player/LiveDesktopFromJoin.svelte'
    import LiveTerminalFromJoin from 'admin/player/LiveTerminalFromJoin.svelte'

    interface Props {
        recording: Recording
    }

    const { recording }: Props = $props()

    interface Encryption {
        format: string
        kind: string
        fingerprints: string[]
    }

    const encryption: Encryption | null = (() => {
        try {
            return JSON.parse(recording.encryption ?? 'null') as Encryption
        } catch {
            return null
        }
    })()

    const base = `/@warpgate/admin/api/recordings/${recording.id}`
    // An HTTP recording has no index
    const files =
        recording.kind === RecordingKind.Traffic
            ? [{ label: 'Traffic (tcpdump)', url: `${base}/tcpdump` }]
            : recording.kind === RecordingKind.Http
              ? [{ label: 'Data', url: `${base}/data` }]
              : [
                    { label: 'Data', url: `${base}/data` },
                    { label: 'Index', url: `${base}/index` },
                ]

    /** The fingerprint as shown: its first 16 hex digits in groups of 4 */
    function short(fingerprint: string): string {
        return fingerprint.slice(0, 16).replace(/(.{4})(?!$)/g, '$1 ')
    }
</script>

<p>
    <span class="badge bg-secondary">Encrypted</span>
    {#if encryption}
        to
        {#each encryption.fingerprints as fingerprint, i (fingerprint)}
            {#if i > 0}
                ,
            {/if}
            <code title={fingerprint}>{short(fingerprint)}</code>
        {/each}
    {/if}
    <a class="ms-2" href="/@warpgate/#/docs/recording-encryption"
        >How to read it</a
    >
</p>

<ul class="list-unstyled">
    {#each files as file (file.url)}
        <li><a href={file.url} download>Download {file.label} (.tar)</a></li>
    {/each}
</ul>

{#if !recording.ended}
    {#if recording.kind === RecordingKind.Terminal}
        <LiveTerminalFromJoin {recording} />
    {:else if recording.kind === RecordingKind.Desktop}
        <LiveDesktopFromJoin {recording} />
    {/if}
{/if}
