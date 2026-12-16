<script lang="ts">
    import { FormGroup, Input } from '@sveltestrap/sveltestrap'
    import type { RegisteredCommandData } from 'admin/lib/api'

    interface Props {
        command: RegisteredCommandData
        disabled?: boolean
        oninput?: () => void
    }

    let { command = $bindable(), disabled = false, oninput }: Props = $props()
</script>

<fieldset {disabled} {oninput}>
    <FormGroup floating label="Name">
        <Input class="font-monospace" bind:value={command.name} />
    </FormGroup>
    <FormGroup floating label="Description">
        <Input bind:value={command.description} />
    </FormGroup>
    <FormGroup floating label="Program">
        <Input
            class="font-monospace"
            placeholder="/usr/bin/systemctl"
            bind:value={command.program}
        />
    </FormGroup>
    <FormGroup floating label="Arguments">
        <Input
            class="font-monospace"
            placeholder="status --no-pager -- {'{unit}'}"
            bind:value={command.args}
        />
    </FormGroup>
    <FormGroup floating label="Parameters (one name = type per line)">
        <textarea
            class="form-control font-monospace"
            style="height: 6rem"
            bind:value={command.params}
        ></textarea>
    </FormGroup>
</fieldset>
