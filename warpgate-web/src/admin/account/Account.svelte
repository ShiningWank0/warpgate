<script lang="ts">
    import { type SidebarItem, useSidebar } from 'common/sidebarState.svelte'
    import { serverInfo } from 'gateway/lib/store'
    import Router from 'svelte-spa-router'
    import { wrap } from 'svelte-spa-router/wrap'

    // The signed-in user's own things. Open to every user signed in with
    // their account (not a ticket); it calls only the user's own API.
    const routes = {
        '/approvals': wrap({
            asyncComponent: () => import('./Approvals.svelte'),
        }),
        '/api-tokens': wrap({
            asyncComponent: () => import('./ApiTokens.svelte'),
        }),
        '/credentials': wrap({
            asyncComponent: () => import('./Credentials.svelte'),
        }),
        '/ticket-requests': wrap({
            asyncComponent: () => import('gateway/TicketRequests.svelte'),
        }),
    }

    useSidebar(() => {
        const items: SidebarItem[] = [
            { title: 'Login approvals', href: '/account/approvals' },
            { title: 'API tokens', href: '/account/api-tokens' },
        ]
        if ($serverInfo?.ownCredentialManagementAllowed) {
            items.push({ title: 'Credentials', href: '/account/credentials' })
        }
        if ($serverInfo?.ticketSelfServiceEnabled) {
            items.push({
                title: 'Ticket requests',
                href: '/account/ticket-requests',
            })
        }
        return items
    })
</script>

<Router {routes} prefix="/account" />
