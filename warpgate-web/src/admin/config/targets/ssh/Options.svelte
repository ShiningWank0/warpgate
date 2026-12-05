<script lang="ts">
    import { faExternalLink } from '@fortawesome/free-solid-svg-icons'
    import { Alert, Button, FormGroup, Input } from '@sveltestrap/sveltestrap'
    import {
        api,
        type SSHClientKey,
        type SshChannelPolicy,
        type Target,
        type TargetOptionsTargetSSHOptions,
    } from 'admin/lib/api'
    import Section from 'admin/lib/Section.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import AsyncButton from 'common/AsyncButton.svelte'
    import CopyableTextArea from 'common/CopyableTextArea.svelte'
    import CopyButton from 'common/CopyButton.svelte'
    import DurationInput from 'common/DurationInput.svelte'
    import { stringifyError } from 'common/errors'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import SecretRefInput, {
        loadSecretBackends,
    } from 'common/SecretRefInput.svelte'
    import { TargetKind } from 'gateway/lib/api'
    import { serverInfo } from 'gateway/lib/store'
    import { untrack } from 'svelte'
    import Fa from 'svelte-fa'
    import CertificateOptions from './CertificateOptions.svelte'
    import TargetSshHostKeyChecker from './KeyChecker.svelte'

    interface Props {
        id: string
        name: string
        options: TargetOptionsTargetSSHOptions
    }

    let { id, name, options }: Props = $props()

    let hostKeyCheckInvalidated = $state(false)
    let sshTargets = $state<Target[]>([])
    let clientKeys = $state<SSHClientKey[]>([])

    api.getSshOwnKeys().then(keys => {
        clientKeys = keys
    })

    // Fork: a target on the shared keys can get a key of its own in one step
    let createdKey = $state<SSHClientKey>()
    let createKeyError = $state<string>()
    let usesSharedKeys = $derived(
        options.auth.kind === 'PublicKey' &&
            !clientKeys.some(
                k =>
                    options.auth.kind === 'PublicKey' &&
                    k.id === options.auth.keyId,
            ),
    )

    async function createTargetKey() {
        createKeyError = undefined
        try {
            const made = await api.createTargetSshOwnKey({ id })
            clientKeys = await api.getSshOwnKeys()
            createdKey = made.key
            clientKeySelectValue = made.key.id
        } catch (err) {
            createKeyError = await stringifyError(err)
        }
    }

    let hasSecretBackends = $state(false)
    loadSecretBackends().then(backends => {
        hasSecretBackends = backends.length > 0
    })

    $effect(() => {
        options // run effect when options get reassigned after saving
        hostKeyCheckInvalidated = false
    })

    api.getTargets().then(targets => {
        sshTargets = targets.filter(
            t => t.options.kind === TargetKind.Ssh && t.id !== id,
        )
    })

    // svelte-ignore state_referenced_locally
    let jumpHostSelectValue = $state(options.jumpHost ?? '')

    $effect(() => {
        const val = jumpHostSelectValue
        untrack(() => {
            options.jumpHost = val || undefined
        })
    })

    // Re-sync from options when the prop is reassigned (e.g. after save)
    $effect(() => {
        const jumpHost = options.jumpHost
        untrack(() => {
            jumpHostSelectValue = jumpHost ?? ''
        })
    })

    // svelte-ignore state_referenced_locally
    let clientKeySelectValue = $state(
        options.auth.kind === 'PublicKey' ? (options.auth.keyId ?? '') : '',
    )

    $effect(() => {
        const val = clientKeySelectValue
        untrack(() => {
            if (options.auth.kind === 'PublicKey') {
                options.auth.keyId = val || undefined
            }
        })
    })

    $effect(() => {
        const keyId =
            options.auth.kind === 'PublicKey' ? options.auth.keyId : undefined
        untrack(() => {
            clientKeySelectValue = keyId ?? ''
        })
    })

    // Same order and wording as the server's SshChannelPolicy
    const channelKinds: { key: keyof SshChannelPolicy; label: string }[] = [
        { key: 'exec', label: 'Command execution (exec)' },
        { key: 'shell', label: 'Interactive shell' },
        { key: 'pty', label: 'Terminal (PTY) allocation' },
        { key: 'sftp', label: 'SFTP subsystem' },
        { key: 'otherSubsystems', label: 'Other subsystems' },
        {
            key: 'localPortForwarding',
            label: 'Local port forwarding (ssh -L, -W, -D)',
        },
        {
            key: 'remotePortForwarding',
            label: 'Remote port forwarding (ssh -R)',
        },
        {
            key: 'localSocketForwarding',
            label: 'Local UNIX socket forwarding',
        },
        {
            key: 'remoteSocketForwarding',
            label: 'Remote UNIX socket forwarding',
        },
        { key: 'x11Forwarding', label: 'X11 forwarding' },
        { key: 'agentForwarding', label: 'Agent forwarding' },
    ]

    function policyWith(value: (key: keyof SshChannelPolicy) => boolean) {
        return Object.fromEntries(
            channelKinds.map(({ key }) => [key, value(key)]),
        ) as unknown as SshChannelPolicy
    }

    // A target saved before the policy existed has none, which the server
    // reads as "everything allowed"
    $effect(() => {
        if (!options.channelPolicy) {
            options.channelPolicy = policyWith(() => true)
        }
    })

    function applyPreset(preset: 'execOnly' | 'unrestricted') {
        options.channelPolicy = policyWith(key =>
            preset === 'unrestricted' ? true : key === 'exec',
        )
    }

    let unrestricted = $derived(
        channelKinds.every(({ key }) => options.channelPolicy?.[key] ?? true),
    )

    let execOnly = $derived(
        channelKinds.every(
            ({ key }) =>
                (options.channelPolicy?.[key] ?? true) === (key === 'exec'),
        ),
    )

    function setNamedOperations(enabled: boolean) {
        options.namedOperations = enabled
            ? {
                  catalog: '',
                  allowChange: [],
                  bundles: '',
                  maxElevationSeconds: 1800,
              }
            : undefined
    }

    function onNamedOperationsSwitch(event: Event) {
        setNamedOperations((event.target as HTMLInputElement).checked)
    }

    function setAllowChange(text: string) {
        if (options.namedOperations) {
            options.namedOperations.allowChange = text
                .split(/[\s,]+/)
                .filter(name => name.length > 0)
        }
    }
</script>

<Section title="Connection" id="connection">
    <OnboardingHint>
        This is how Warpgate itself should connect to this target.
    </OnboardingHint>

    <div class="row">
        {#if sshTargets.length}
            <div class="col">
                <FormGroup floating label="Jump host">
                    <select
                        class="form-control"
                        bind:value={jumpHostSelectValue}
                    >
                        <option value="">Direct connection</option>
                        {#each sshTargets as target (target.id)}
                            <option value={target.id}>{target.name}</option>
                        {/each}
                    </select>
                </FormGroup>
            </div>
        {/if}
        <div class="col" style="flex-grow: 2">
            <FormGroup floating label="Target host">
                <input
                    class="form-control"
                    bind:value={options.host}
                    onchange={() => (hostKeyCheckInvalidated = true)}
                >
            </FormGroup>
        </div>
        <div class="col">
            <FormGroup floating label="Target port">
                <input
                    class="form-control"
                    type="number"
                    bind:value={options.port}
                    min="1"
                    max="65535"
                    step="1"
                    onchange={() => (hostKeyCheckInvalidated = true)}
                >
            </FormGroup>
        </div>
    </div>

    {#if $adminPermissions.targetsEdit}
        <div class="mb-3">
            {#if !hostKeyCheckInvalidated}
                <TargetSshHostKeyChecker {id} {options} />
            {:else}
                <Alert color="secondary">
                    Save changes to see the host key validation status
                </Alert>
            {/if}
        </div>
    {/if}
</Section>

<Section title="Authentication" id="authentication">
    <OnboardingHint>
        This is how Warpgate itself will authenticate against the target.
    </OnboardingHint>

    <FormGroup floating label="Username">
        <input
            class="form-control"
            placeholder="Use the currently logged in user's name"
            bind:value={options.username}
        >
    </FormGroup>

    {#if options.auth.kind === 'PublicKey'}
        <OnboardingHint>
            Click the link on the right to see which key you should paste into
            <code>authorized_keys</code>.
        </OnboardingHint>
    {/if}

    <div class="d-flex">
        <FormGroup floating label="Authenticate using" class="w-100">
            <select bind:value={options.auth.kind} class="form-control">
                <option value="PublicKey">Warpgate's own private keys</option>
                <option value="Password">Password</option>
                {#if hasSecretBackends || options.auth.kind === 'Certificate'}
                    <option value="Certificate">
                        Certificate signed by a secret backend's SSH CA
                    </option>
                {/if}
                {#if $serverInfo?.runningOnEc2}
                    <option value="IamRole">IAM Role</option>
                {/if}
            </select>
        </FormGroup>
        {#if options.auth.kind === 'PublicKey'}
            <FormGroup floating label="Key" class="w-100 ms-3">
                <select class="form-control" bind:value={clientKeySelectValue}>
                    <option value="">Shared keys</option>
                    {#each clientKeys as key (key.id)}
                        <option value={key.id}>
                            {key.label}
                            ({key.kind}){key.isDefault ? ' — shared' : ''}
                        </option>
                    {/each}
                </select>
            </FormGroup>
            <a
                class="btn btn-link mb-3 d-flex align-items-center"
                href="/@warpgate/admin#/manage/ssh"
                target="_blank"
            >
                <Fa fw icon={faExternalLink} />
            </a>
        {/if}
        {#if options.auth.kind === 'Password'}
            <div class="w-100 ms-3 d-flex align-items-center">
                <SecretRefInput
                    bind:value={options.auth.password}
                    inlineLabel="Password"
                    disabled={!$adminPermissions.targetsEdit}
                    intendedUsage={{
                        kind: 'Target',
                        id,
                        name,
                    }}
                />
            </div>
        {/if}
    </div>

    {#if options.auth.kind === 'PublicKey'}
        <FormGroup floating label="Public key location (a note)">
            <input
                class="form-control"
                maxlength="512"
                placeholder="~/.ssh/authorized_keys"
                data-testid="key-location-input"
                bind:value={options.auth.keyLocation}
            >
        </FormGroup>
        <OnboardingHint>
            Where the public key is registered on the target, for example the
            path of its authorized_keys file. It is shown when the key is
            replaced. Warpgate never reads or changes that place.
        </OnboardingHint>
        {#if createKeyError}
            <Alert color="danger">{createKeyError}</Alert>
        {/if}
        {#if createdKey && options.auth.keyId === createdKey.id}
            <Alert color="success">
                This target now has its own key. Add this public key to the
                target's authorized_keys file.
            </Alert>
            <CopyableTextArea label="Public key" value={createdKey.publicKey} />
            <CopyButton
                class="d-inline-flex align-items-center mb-3"
                color="secondary"
                outline
                text={createdKey.publicKey}
                label="Copy public key"
            />
        {:else if usesSharedKeys &&
            $adminPermissions.targetsEdit &&
            $adminPermissions.configEdit}
            <div class="mb-3">
                <AsyncButton
                    color="secondary"
                    outline
                    type="button"
                    click={createTargetKey}
                >
                    Create a key for this target
                </AsyncButton>
            </div>
        {/if}
    {/if}

    {#if options.auth.kind === 'Certificate'}
        <CertificateOptions bind:auth={options.auth} />
    {/if}
</Section>

<Section title="Security" id="security">
    <div class="d-flex">
        <Input
            class="mb-0 me-2"
            type="switch"
            label="Allow insecure SSH algorithms (e.g. for older network devices)"
            bind:checked={options.allowInsecureAlgos}
        />
    </div>
</Section>

<Section title="Allowed channels" id="channel-policy">
    <OnboardingHint>
        What users may open through this target. The gateway refuses anything
        switched off here before it reaches the target, and logs the refusal.
        Commands inside an allowed shell or exec are for the target to restrict.
    </OnboardingHint>

    <div class="d-flex gap-2 mb-3">
        <Button
            color="secondary"
            outline
            disabled={!$adminPermissions.targetsEdit}
            on:click={() => applyPreset('execOnly')}
        >
            Exec only, no forwarding
        </Button>
        <Button
            color="secondary"
            outline
            disabled={!$adminPermissions.targetsEdit}
            on:click={() => applyPreset('unrestricted')}
        >
            Allow everything
        </Button>
    </div>

    {#if options.channelPolicy}
        {#each channelKinds as kind (kind.key)}
            <Input
                class="mb-2"
                type="switch"
                label={kind.label}
                disabled={!$adminPermissions.targetsEdit}
                bind:checked={options.channelPolicy[kind.key]}
            />
        {/each}
        {#if !unrestricted}
            <Alert color="info" class="mt-3 mb-0">
                Restricted: request types Warpgate cannot classify are refused
                too. Web SSH and the target selection menu need an interactive
                shell and a terminal.
            </Alert>
        {/if}
    {/if}
</Section>

<Section title="Named operations" id="named-operations">
    <OnboardingHint>
        For agents: every exec request must be an operation from the catalog,
        with typed arguments. See docs/named-operations.md.
    </OnboardingHint>

    <Input
        class="mb-3"
        type="switch"
        label="Only allow operations from a catalog"
        disabled={!$adminPermissions.targetsEdit}
        checked={!!options.namedOperations}
        on:change={onNamedOperationsSwitch}
    />

    {#if options.namedOperations}
        {#if !execOnly}
            <Alert color="danger">
                Named operations need the "Exec only, no forwarding" channel
                policy. Until it is set, every exec request is refused.
            </Alert>
        {/if}
        <FormGroup floating label="Catalog">
            <textarea
                class="form-control font-monospace"
                style="height: 20rem"
                disabled={!$adminPermissions.targetsEdit}
                bind:value={options.namedOperations.catalog}
            ></textarea>
        </FormGroup>
        <FormGroup floating label="Change operations allowed to run (names)">
            <input
                class="form-control"
                disabled={!$adminPermissions.targetsEdit}
                value={options.namedOperations.allowChange?.join(' ') ?? ''}
                onchange={e => setAllowChange(e.currentTarget.value)}
            >
        </FormGroup>
        <FormGroup floating label="Bundles a ticket may grant">
            <textarea
                class="form-control font-monospace"
                style="height: 12rem"
                disabled={!$adminPermissions.targetsEdit}
                bind:value={options.namedOperations.bundles}
            ></textarea>
        </FormGroup>
        <DurationInput
            label="Longest ticket that grants operations"
            seconds={options.namedOperations.maxElevationSeconds}
            onChange={seconds => {
                if (options.namedOperations && seconds) {
                    options.namedOperations.maxElevationSeconds = seconds
                }
            }}
        />
    {/if}
</Section>
