<script lang="ts">
    import { Alert, Button, Form, FormGroup } from '@sveltestrap/sveltestrap'
    import {
        api,
        KubernetesImpersonation,
        RdpTargetCompression,
        RdpTlsSecurity,
        type SSHClientKey,
        SshCryptoLevel,
        type TargetGroup,
        type TargetOptions,
        TlsMode,
    } from 'admin/lib/api'
    import PermissionGate from 'admin/lib/PermissionGate.svelte'
    import { adminPermissions } from 'admin/lib/store'
    import { DEFAULT_PORTS } from 'admin/lib/targetAddress'
    import CopyableTextArea from 'common/CopyableTextArea.svelte'
    import CopyButton from 'common/CopyButton.svelte'
    import { stringifyError } from 'common/errors'
    import OnboardingHint from 'common/OnboardingHint.svelte'
    import { TargetKind } from 'gateway/lib/api'
    import { onMount } from 'svelte'
    import { replace } from 'svelte-spa-router'

    interface Props {
        params: { kind: string }
    }

    let { params }: Props = $props()

    let error: string | null = $state(null)
    let name = $state('')
    let groups: TargetGroup[] = $state([])
    let selectedGroupId: string | undefined = $state()

    // Fork: the key an SSH target uses. GENERATE makes a key of its own
    // together with the target; '' is the shared keys; otherwise a key ID.
    const GENERATE = 'generate'
    let clientKeys: SSHClientKey[] = $state([])
    let keyChoice = $state(GENERATE)
    // After saving: the target and the key to register on it
    let created: { id: string; name: string; key: SSHClientKey } | undefined =
        $state()

    async function create() {
        try {
            const options: TargetOptions | undefined = {
                Ssh: {
                    kind: TargetKind.Ssh,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.Ssh,
                    username: 'root',
                    allowInsecureAlgos: false,
                    cryptoLevel: SshCryptoLevel.Modern,
                    auth: {
                        kind: 'PublicKey' as const,
                        keyId:
                            keyChoice && keyChoice !== GENERATE
                                ? keyChoice
                                : undefined,
                    },
                },
                Http: {
                    kind: TargetKind.Http,
                    url: 'http://192.168.0.1',
                    tls: {
                        mode: TlsMode.Preferred,
                        verify: true,
                    },
                    headers: {},
                },
                MySql: {
                    kind: TargetKind.MySql,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.MySql,
                    tls: {
                        mode: TlsMode.Required,
                        verify: true,
                    },
                    username: 'root',
                    auth: {
                        kind: 'Password' as const,
                        password: '',
                    },
                },
                Postgres: {
                    kind: TargetKind.Postgres,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.Postgres,
                    tls: {
                        mode: TlsMode.Required,
                        verify: true,
                    },
                    username: 'postgres',
                    protocolVersion: '3.2' as const,
                    auth: {
                        kind: 'Password' as const,
                        password: '',
                    },
                },
                Kubernetes: {
                    kind: TargetKind.Kubernetes,
                    clusterUrl: 'https://kubernetes.example.com:6443',
                    tls: {
                        mode: TlsMode.Preferred,
                        verify: true,
                    },
                    auth: {
                        kind: 'Certificate' as const,
                        certificate: '',
                        privateKey: '',
                    },
                    impersonation: KubernetesImpersonation.Off,
                },
                Vnc: {
                    kind: TargetKind.Vnc,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.Vnc,
                    auth: {
                        kind: 'None' as const,
                    },
                },
                Rdp: {
                    kind: TargetKind.Rdp,
                    host: '192.168.0.1',
                    port: DEFAULT_PORTS.Rdp,
                    username: 'Administrator',
                    auth: {
                        kind: 'Password' as const,
                        password: '',
                    },
                    verifyTls: false,
                    interactiveLogon: false,
                    tlsSecurity: RdpTlsSecurity.Tls12,
                    compression: RdpTargetCompression.Remotefx,
                },
            }[params.kind]
            if (!options) {
                return
            }
            const targetDataRequest = {
                name,
                options,
                groupId: selectedGroupId,
                requireApproval: false,
                ticketRequestsDisabled: false,
                ticketRequireApproval: false,
            }
            if (params.kind === 'Ssh' && keyChoice === GENERATE) {
                const made = await api.createTargetWithSshOwnKey({
                    targetDataRequest,
                })
                created = {
                    id: made.target.id,
                    name: made.target.name,
                    key: made.key,
                }
                return
            }
            const target = await api.createTarget({ targetDataRequest })
            const key = clientKeys.find(k => k.id === keyChoice)
            if (params.kind === 'Ssh' && key) {
                created = { id: target.id, name: target.name, key }
                return
            }
            replace(`/manage/targets/${target.id}`)
        } catch (err) {
            error = await stringifyError(err)
        }
    }

    onMount(async () => {
        try {
            if (params.kind === 'Ssh') {
                if (!$adminPermissions.sshKeysCreate) {
                    keyChoice = ''
                }
                clientKeys = (await api.getSshOwnKeys()).filter(
                    k => !k.isDefault,
                )
            }
            groups = await api.listTargetGroups()
        } catch (err) {
            error = await stringifyError(err)
        }
    })
</script>

<PermissionGate
    perm="targetsCreate"
    message="You have no permission to manage targets."
>
    <div class="container-max-md">
        {#if error}
            <Alert color="danger">{error}</Alert>
        {/if}

        <div class="page-summary-bar">
            <h1>add a target</h1>
        </div>

        {#if created}
            <div class="narrow-page" data-testid="created-target-key">
                <h4>{created.name}</h4>
                <p>
                    The target was created. Add this public key to the target's
                    authorized_keys file.
                </p>
                <p class="text-muted">
                    {created.key.label}
                    ({created.key.kind})
                </p>
                <CopyableTextArea
                    label="Public key"
                    value={created.key.publicKey}
                />
                <div class="d-flex flex-wrap gap-2">
                    <CopyButton
                        class="d-inline-flex align-items-center"
                        color="secondary"
                        outline
                        text={created.key.publicKey}
                        label="Copy public key"
                    />
                    <Button
                        color="primary"
                        on:click={() =>
                            replace(`/manage/targets/${created?.id}`)}
                    >
                        Open target settings
                    </Button>
                </div>
            </div>
        {:else}
            <OnboardingHint>Your users will see this name</OnboardingHint>

            <div class="narrow-page">
                <Form
                    on:submit={e => {
                        create()
                        e.preventDefault()
                    }}
                >
                    <!-- Defualt button for key handling -->
                    <Button class="d-none" type="submit"></Button>

                    <FormGroup floating label="Name">
                        <!-- svelte-ignore a11y_autofocus -->
                        <input
                            class="form-control"
                            autofocus
                            required
                            bind:value={name}
                        >
                    </FormGroup>

                    {#if groups.length > 0}
                        <FormGroup floating label="Group">
                            <select
                                class="form-control"
                                bind:value={selectedGroupId}
                            >
                                <option value={undefined}>No group</option>
                                {#each groups as group (group.id)}
                                    <option value={group.id}>
                                        {group.name}
                                    </option>
                                {/each}
                            </select>
                        </FormGroup>
                    {/if}

                    {#if params.kind === 'Ssh'}
                        <FormGroup floating label="Key to use">
                            <select
                                class="form-control"
                                data-testid="key-choice"
                                bind:value={keyChoice}
                            >
                                {#if $adminPermissions.sshKeysCreate}
                                    <option value={GENERATE}>
                                        Generate (a new key for this target
                                        only)
                                    </option>
                                {/if}
                                <option value="">Shared keys</option>
                                {#each clientKeys as key (key.id)}
                                    <option value={key.id}>
                                        {key.label}
                                        ({key.kind})
                                    </option>
                                {/each}
                            </select>
                        </FormGroup>
                    {/if}

                    <Button color="primary" type="submit">Create target</Button>
                </Form>
            </div>
        {/if}
    </div>
</PermissionGate>
