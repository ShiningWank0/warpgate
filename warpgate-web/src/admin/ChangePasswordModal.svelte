<script lang="ts">
    import {
        Alert,
        Button,
        Form,
        FormGroup,
        Input,
        Modal,
        ModalBody,
        ModalFooter,
    } from '@sveltestrap/sveltestrap'
    import { ResponseError as AdminApiResponseError } from 'admin/lib/api'
    import { stringifyError } from 'common/errors'
    import { PasswordPolicyViolation } from 'gateway/lib/api'

    interface Props {
        isOpen: boolean
        // Stores the new password in place of the old one. A rejected promise
        // means that nothing was changed.
        change: (password: string) => Promise<void>
    }

    let { isOpen = $bindable(true), change }: Props = $props()
    let password = $state('')
    let repeated = $state('')
    let mismatch = $state(false)
    let policyViolations = $state<PasswordPolicyViolation[]>([])
    let error: string | undefined = $state()
    let busy = $state(false)
    let field: HTMLInputElement | undefined = $state()

    async function _save() {
        if (busy || !password) {
            return
        }
        mismatch = password !== repeated
        if (mismatch) {
            return
        }
        busy = true
        error = undefined
        try {
            await change(password)
            policyViolations = []
            password = ''
            repeated = ''
            isOpen = false
        } catch (e) {
            if (
                e instanceof AdminApiResponseError &&
                e.response.status === 422
            ) {
                policyViolations = await e.response.json()
            } else {
                policyViolations = []
                error = await stringifyError(e)
            }
        } finally {
            busy = false
        }
    }

    function _cancel() {
        isOpen = false
        password = ''
        repeated = ''
    }
</script>

<Modal toggle={_cancel} {isOpen} on:open={() => field?.focus()}>
    <Form
        on:submit={e => {
            _save()
            e.preventDefault()
        }}
    >
        <ModalBody>
            <FormGroup floating label="Enter a new password">
                <Input
                    bind:inner={field}
                    type="password"
                    placeholder="New password"
                    required
                    autocomplete="new-password"
                    bind:value={password}
                />
            </FormGroup>
            <FormGroup floating label="Enter the new password again">
                <Input
                    type="password"
                    placeholder="New password"
                    required
                    autocomplete="new-password"
                    bind:value={repeated}
                />
            </FormGroup>
            {#if mismatch}
                <Alert color="danger">The two passwords do not match.</Alert>
            {/if}
            {#if policyViolations.length}
                <Alert color="danger">
                    Password must meet the following requirements:
                    <ul class="m-0">
                        {#each policyViolations as violation (violation)}
                            <li>
                                {#if violation ===
                                    PasswordPolicyViolation.MissingDigit}
                                    Must contain a digit
                                {:else if violation ===
                                    PasswordPolicyViolation.MissingLowercase}
                                    Must contain a lowercase letter
                                {:else if violation ===
                                    PasswordPolicyViolation.MissingUppercase}
                                    Must contain an uppercase letter
                                {:else if violation ===
                                    PasswordPolicyViolation.MissingSpecial}
                                    Must contain a special character
                                {:else if violation ===
                                    PasswordPolicyViolation.TooShort}
                                    Must be longer
                                {/if}
                            </li>
                        {/each}
                    </ul>
                </Alert>
            {/if}
            {#if error}
                <Alert color="danger">{error}</Alert>
            {/if}
            <small class="d-block text-muted">
                The old password stops working as soon as the new one is saved.
            </small>
        </ModalBody>
        <ModalFooter>
            <Button
                class="modal-button"
                color="primary"
                type="submit"
                disabled={busy}
            >
                Change
            </Button>

            <Button
                class="modal-button"
                color="secondary"
                type="button"
                on:click={_cancel}
            >
                Cancel
            </Button>
        </ModalFooter>
    </Form>
</Modal>
