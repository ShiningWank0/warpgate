<script lang="ts">
    import { Alert } from '@sveltestrap/sveltestrap'
    import CredentialManager from 'gateway/CredentialManager.svelte'
    import { serverInfo } from 'gateway/lib/store'
</script>

<div class="page-summary-bar">
    <h1>Credentials</h1>
</div>

{#if $serverInfo}
    {#if $serverInfo.ownCredentialManagementAllowed}
        <CredentialManager />
    {:else}
        <Alert color="info">
            Credential management is disabled by your administrator
        </Alert>
    {/if}
{/if}
