<script lang="ts">
    import { FormGroup, Input } from '@sveltestrap/sveltestrap'
    import type {
        ParameterValues,
        SshHostKeyVerificationMode,
    } from 'admin/lib/api'
    import HelpText from 'admin/lib/HelpText.svelte'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import Section from 'admin/lib/Section.svelte'
    import Subsection from 'admin/lib/Subsection.svelte'
    import OperationalSettings, {
        type OperationalField,
    } from './OperationalSettings.svelte'
    import ParametersForm from './ParametersForm.svelte'

    let parameters: ParameterValues | undefined = $state()

    const sessionLimits: OperationalField[] = [
        {
            key: 'ssh.session_open_timeout',
            label: 'Session open timeout',
            description:
                'From connection until target login. New connections only.',
        },
        {
            key: 'ssh.session_max_age',
            label: 'Maximum session age',
            description: 'Counted from target login. New connections only.',
        },
        {
            key: 'ssh.shell_command_detection',
            label: 'Log shell commands',
            description: 'Inferred from the terminal. New sessions only.',
        },
    ]
</script>

<ParametersForm
    title="SSH"
    fields={[
        'sshClientAuthKeyboardInteractive',
        'sshClientAuthPassword',
        'sshClientAuthPublickey',
        'sshHostKeyVerification',
        'sshPostQuantumHostKeyEnabled',
    ]}
    bind:parameters
>
    {#snippet children(parameters)}
        <Section id="methods" title="Allowed authentication methods">
            <HelpText>
                Controls which authentication methods are offered to SSH
                clients. Disabling password authentication can help prevent
                brute-force attacks.
            </HelpText>
            <label
                for="sshClientAuthPublickey"
                class="d-flex align-items-center mb-2"
            >
                <Input
                    id="sshClientAuthPublickey"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.sshClientAuthPublickey}
                />
                <div>Public key authentication</div>
            </label>
            <label
                for="sshClientAuthPassword"
                class="d-flex align-items-center mb-2"
            >
                <Input
                    id="sshClientAuthPassword"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.sshClientAuthPassword}
                />
                <div>Password authentication</div>
            </label>
            <label
                for="sshClientAuthKeyboardInteractive"
                class="d-flex align-items-center"
            >
                <Input
                    id="sshClientAuthKeyboardInteractive"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.sshClientAuthKeyboardInteractive}
                />
                <div>
                    Keyboard-interactive authentication (OTP, 2FA prompts)
                </div>
            </label>

            <Subsection title="Target host keys">
                <FormGroup floating label="Unknown host key handling">
                    <select
                        id="sshHostKeyVerification"
                        class="form-select"
                        value={parameters.sshHostKeyVerification ?? 'Prompt'}
                        onchange={e =>
                            (parameters.sshHostKeyVerification = e.currentTarget
                                .value as SshHostKeyVerificationMode)}
                    >
                        <option value="Prompt">
                            Ask the user to trust the key
                        </option>
                        <option value="AutoAccept">
                            Trust and remember the key
                        </option>
                        <option value="AutoReject">Refuse to connect</option>
                        <option value="Ignore">
                            Don't check host keys at all
                        </option>
                    </select>
                </FormGroup>
            </Subsection>
        </Section>

        <Section id="host-keys" title="Host keys">
            <label
                for="sshPostQuantumHostKeyEnabled"
                class="d-flex align-items-center"
            >
                <Input
                    id="sshPostQuantumHostKeyEnabled"
                    class="mb-0 me-2"
                    type="switch"
                    bind:checked={parameters.sshPostQuantumHostKeyEnabled}
                />
                <div>Offer the ML-DSA-44 + Ed25519 (post-quantum) host key</div>
            </label>
            <HelpText>
                If the ML-DSA key has not been previously enabled, clients that
                already trust Warpgate might report "unknown/changed host key"
                once you enable it. OpenSSH already knows to prefer the known
                key type and will handle this gracefully.
            </HelpText>
        </Section>
    {/snippet}
</ParametersForm>

<div class="container-max-md">
    <PermissionGate perm="configEdit" message={undefined}>
        <Section id="session-limits" title="Session limits">
            <OperationalSettings fields={sessionLimits} />
        </Section>
    </PermissionGate>
</div>
