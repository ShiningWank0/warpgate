<script lang="ts">
    // An encrypted terminal recording in progress, shown from the moment the
    // viewer joined. Its files cannot be read here, so there is no history:
    // the screen starts blank and fills as the session writes. Snapshots
    // in the stream are skipped, as they would show the screen from before
    // the join.
    import { Terminal } from '@xterm/xterm'
    import type { Recording } from 'admin/lib/api'
    import { LiveRecordingStream } from 'common/liveRecordingStream'
    import { onDestroy, onMount } from 'svelte'

    interface Props {
        recording: Recording
    }

    const { recording }: Props = $props()

    type TerminalItem =
        | { time: number; snapshot: string }
        | { time: number; stream?: 'Input' | 'Output' | 'Error'; data: string }
        | { time: number; cols: number; rows: number }

    let container: HTMLDivElement
    let status: 'connecting' | 'live' | 'gap' | 'not-live' | 'ended' =
        $state('connecting')
    let ptyMode = false
    const term = new Terminal({ scrollback: 1000 })
    let stream: LiveRecordingStream | undefined

    function decode(b64: string): string {
        const bin = atob(b64)
        const bytes = new Uint8Array(bin.length)
        for (let i = 0; i < bin.length; i++) {
            bytes[i] = bin.charCodeAt(i)
        }
        return new TextDecoder('utf-8', { fatal: false }).decode(bytes)
    }

    function write(data: string): Promise<void> {
        const text = ptyMode ? data : data.replace(/\n/g, '\r\n')
        return new Promise(resolve => term.write(text, resolve))
    }

    onMount(() => {
        term.open(container)
        stream = new LiveRecordingStream(
            `wss://${location.host}/@warpgate/admin/api/recordings/${recording.id}/stream`,
            {
                onStart: live => {
                    status = live ? 'live' : 'not-live'
                },
                onGap: () => {
                    status = 'gap'
                },
                onEnd: () => {
                    status = 'ended'
                },
                onNext: async raw => {
                    const item = raw as TerminalItem
                    if ('cols' in item) {
                        ptyMode ||= Boolean(item.cols)
                        if (item.cols && item.rows) {
                            // The gateway's emulator bounds
                            term.resize(
                                Math.min(item.cols, 1024),
                                Math.min(item.rows, 512),
                            )
                        }
                    } else if ('data' in item && item.stream !== 'Input') {
                        await write(decode(item.data))
                    }
                },
            },
        )
        void stream.splice(0)
    })

    onDestroy(() => {
        stream?.close()
        term.dispose()
    })
</script>

<div class="text-muted small mb-2">
    {#if status === 'live'}
        live from now
    {:else if status === 'gap'}
        live from now (some output skipped)
    {:else if status === 'not-live'}
        not live
    {:else if status === 'ended'}
        ended
    {:else}
        connecting
    {/if}
</div>
<div class="live-terminal" bind:this={container}></div>

<style lang="scss">
    @import "../../../node_modules/@xterm/xterm/css/xterm.css";

    .live-terminal {
        background: #262626;
        padding: 0.5rem;
    }
</style>
