<script lang="ts">
    import { faCog } from '@fortawesome/free-solid-svg-icons'
    import { Badge } from '@sveltestrap/sveltestrap'
    import AdminName from 'admin/lib/AdminName.svelte'
    import { adminTint } from 'admin/lib/appearanceMarks'
    import Fa from 'svelte-fa'
    import { link } from 'svelte-spa-router'

    export let id: string
    export let name: string
</script>

<Badge
    color="warning"
    class="d-flex align-items-center {$adminTint('role', id)}"
>
    <Fa icon={faCog} class="me-2" />
    <a href="/manage/access-roles/{id}" use:link
        ><AdminName kind="role" {id} {name} bare /></a
    >
</Badge>
