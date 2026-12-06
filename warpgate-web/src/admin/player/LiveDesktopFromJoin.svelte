<script lang="ts">
    // An encrypted desktop recording in progress, shown from the moment the
    // viewer joined. Its files cannot be read here, so there is no history:
    // the picture builds up from the updates sent after the join, and is
    // whole at the next full frame (at most about 10 seconds).
    import type { Recording } from 'admin/lib/api'
    import {
        applyDesktopFrame,
        type DesktopFrame,
        isDesktopFrameType,
    } from 'common/desktopCanvas'
    import { LiveRecordingStream } from 'common/liveRecordingStream'
    import { onDestroy, onMount } from 'svelte'

    interface Props {
        recording: Recording
    }

    const { recording }: Props = $props()

    let canvas: HTMLCanvasElement
    let status: 'connecting' | 'live' | 'gap' | 'not-live' | 'ended' =
        $state('connecting')
    let stream: LiveRecordingStream | undefined

    onMount(() => {
        const ctx = canvas.getContext('2d')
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
                    const item = raw as DesktopFrame
                    if (ctx && isDesktopFrameType(item.type)) {
                        await applyDesktopFrame(canvas, ctx, item)
                    }
                },
            },
        )
        void stream.splice(0)
    })

    onDestroy(() => stream?.close())
</script>

<div class="text-muted small mb-2">
    {#if status === 'live'}
        live from now
    {:else if status === 'gap'}
        live from now (some updates skipped)
    {:else if status === 'not-live'}
        not live
    {:else if status === 'ended'}
        ended
    {:else}
        connecting
    {/if}
</div>
<canvas class="live-desktop" bind:this={canvas}></canvas>

<style lang="scss">
    .live-desktop {
        max-width: 100%;
        background: #262626;
    }
</style>
