<script lang="ts">
    import { faGithub } from '@fortawesome/free-brands-svg-icons'
    import { faNavicon } from '@fortawesome/free-solid-svg-icons'
    import { Alert, Button } from '@sveltestrap/sveltestrap'
    import AuthBar from 'common/AuthBar.svelte'
    import Brand from 'common/Brand.svelte'
    import Loadable from 'common/Loadable.svelte'
    import Redirect from 'common/Redirect.svelte'
    import RequestsButton from 'common/RequestsButton.svelte'
    import Sidebar from 'common/Sidebar.svelte'
    import { sidebar } from 'common/sidebarState.svelte'
    import ThemeSwitcher from 'common/ThemeSwitcher.svelte'
    import LanguageSwitcher from 'fork-i18n/LanguageSwitcher.svelte'
    import { SyncStatus } from 'gateway/lib/api'
    import { reloadServerInfo, serverInfo } from 'gateway/lib/store'
    import { get } from 'svelte/store'
    import Fa from 'svelte-fa'
    import Router, {
        link,
        replace,
        router,
        type WrappedComponent,
    } from 'svelte-spa-router'
    import active from 'svelte-spa-router/active'
    import { type WrapOptions, wrap } from 'svelte-spa-router/wrap'
    import { hasAdminAccess } from './lib/store'

    async function init() {
        await reloadServerInfo()
        if (!get(serverInfo)?.username) {
            // Not logged in: redirect to the (gateway) login page, preserving this admin
            // URL — hash route included — as `next` so we return exactly here afterwards.
            // (The admin shell is no longer server-gated, so this runs client-side where
            // the SPA hash route is known.)
            const next = location.pathname + location.hash
            location.assign(
                `/@warpgate#/login?next=${encodeURIComponent(next)}`,
            )
            await new Promise(() => undefined)
        }
        if (get(serverInfo)?.needsMfaSetup) {
            location.assign('/@warpgate#/mfa-setup')
            await new Promise(() => undefined)
        }
        if (get(serverInfo)?.authorizedViaTicket) {
            // A ticket is for one target, not for the account
            location.assign('/@warpgate')
            await new Promise(() => undefined)
        }
    }

    // Every signed-in user gets this shell for their own account; the rest
    // needs an admin permission. The admin API checks each request itself,
    // this only keeps the menus out of the way.
    function requireAdmin() {
        if (get(hasAdminAccess)) {
            return true
        }
        replace('/account')
        return false
    }

    function adminRoute(options: WrapOptions): WrappedComponent {
        return wrap({ ...options, conditions: [requireAdmin] })
    }

    const initPromise = init()

    const routes: Record<string, WrappedComponent> = {
        '/account': wrap({
            component: Redirect,
            props: { to: '/account/approvals' },
        }),
        '/account/*': wrap({
            asyncComponent: () => import('./account/Account.svelte'),
        }),
        '/': adminRoute({
            component: Redirect,
            props: { to: '/status/sessions' },
        }),
        '/status/recordings/:id': adminRoute({
            asyncComponent: () => import('./status/Recording.svelte'),
        }),
        '/log': adminRoute({
            asyncComponent: () => import('./Log.svelte'),
        }),
        '/log/user/:id': adminRoute({
            asyncComponent: () => import('./Log.svelte'),
            props: {
                filterKind: 'user',
            },
        }),
        '/log/access-role/:id': adminRoute({
            asyncComponent: () => import('./Log.svelte'),
            props: {
                filterKind: 'access-role',
            },
        }),
        '/log/admin-role/:id': adminRoute({
            asyncComponent: () => import('./Log.svelte'),
            props: {
                filterKind: 'admin-role',
            },
        }),
        '/manage': adminRoute({
            component: Redirect,
            props: { to: '/manage/targets' },
        }),
        '/manage/*': adminRoute({
            asyncComponent: () => import('./config/Manage.svelte'),
        }),
        '/config': adminRoute({
            component: Redirect,
            props: { to: '/config/parameters/auth' },
        }),
        '/config/*': adminRoute({
            asyncComponent: () => import('./config/Config.svelte'),
        }),
        '/status': adminRoute({
            component: Redirect,
            props: { to: '/status/sessions' },
        }),
        '/status/*': adminRoute({
            asyncComponent: () => import('./status/Status.svelte'),
        }),
    }

    const wideMode = $derived(router.location.startsWith('/log'))
</script>

<Loadable promise={initPromise}>
    <div
        class="app"
        class:container-lg={!wideMode}
        class:container-max={wideMode}
    >
        <header>
            {#if sidebar.items}
                <Button
                    color="link"
                    class="d-lg-none pe-3 ps-2"
                    aria-label="Menu"
                    onclick={() => (sidebar.open = true)}
                >
                    <Fa icon={faNavicon} />
                </Button>
            {/if}
            <a href="/@warpgate" class="d-flex logo-link me-4">
                <Brand />
            </a>
            {#if $serverInfo?.username && $hasAdminAccess}
                <a
                    class="navlink"
                    use:link
                    use:active={{ path: /^\/status\// }}
                    href="/status/sessions"
                >
                    Status
                </a>
                <a
                    class="navlink"
                    use:link
                    use:active={{ path: /^\/manage\// }}
                    href="/manage"
                >
                    Manage
                </a>
                <a
                    class="navlink"
                    use:link
                    use:active={{ path: /^\/config\// }}
                    href="/config"
                >
                    Config
                </a>
                <a class="navlink" use:link use:active href="/log">Log</a>
            {/if}
            {#if $serverInfo?.username}
                <a
                    class="navlink"
                    use:link
                    use:active={{ path: /^\/account\// }}
                    href="/account"
                >
                    My account
                </a>
            {/if}
            <span class="ms-3"></span>
            <div class="ms-auto d-flex align-items-center">
                <RequestsButton collapsed class="me-4" />
                <AuthBar />
            </div>
        </header>
        <main>
            {#if $serverInfo?.configWarnings?.length}
                <Alert color="warning" fade={false} class="mb-3">
                    <strong>Issues found:</strong>
                    <ul class="mb-0 mt-2">
                        {#each $serverInfo.configWarnings as warning (warning)}
                            <li>{warning}</li>
                        {/each}
                    </ul>
                </Alert>
            {/if}
            {#if $serverInfo?.gitopsSync?.status === SyncStatus.Failed}
                <Alert color="danger" fade={false} class="mb-3">
                    <strong>GitOps sync is failing:</strong>
                    {$serverInfo.gitopsSync.error?.split('\n')[0]}
                    <a href="/status/gitops" use:link>Details</a>
                </Alert>
            {/if}
            <div class="d-flex">
                {#if sidebar.items}
                    <Sidebar />
                {/if}
                <div class="content">
                    <Router {routes} />
                </div>
            </div>
        </main>

        <footer class="d-flex flex-wrap mt-5 gap-3">
            <div>
                {$serverInfo?.version}
            </div>
            &middot;
            <div class="d-flex align-items-center gap-2">
                <Fa icon={faGithub} class="text-muted" />
                <a
                    target="_blank"
                    href="https://github.com/ShiningWank0/warpgate"
                >
                    GitHub
                </a>
            </div>
            <div class="me-auto"></div>
            <ThemeSwitcher />
            <LanguageSwitcher />
        </footer>
    </div>
</Loadable>

<style lang="scss">
    @media (max-width: 767px) {
        .logo-link {
            display: none !important;
        }
    }

    .app {
        min-height: 100vh;
        display: flex;
        flex-direction: column;

        &.container-max {
            margin: 0 30px;
        }
    }

    header, footer {
        flex: none;
    }

    .content {
        flex: 1 0 0;
        min-width: 0;
    }

    .navlink {
        margin-bottom: 2px;
        font-size: 1.25rem;
        margin-right: 15px;
    }

    main {
        flex: 1 0 0;
        min-width: 0;
        display: flex;
        flex-direction: column;
    }

    header {
        display: flex;
        align-items: center;
        padding: 7px 0;
        margin: 10px 0 20px;

    }
</style>
