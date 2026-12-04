<script lang="ts">
    import { faUser } from '@fortawesome/free-regular-svg-icons'
    import { Badge } from '@sveltestrap/sveltestrap'
    import AdminName from 'admin/lib/AdminName.svelte'
    import { adminTint } from 'admin/lib/appearanceMarks'
    import { adminPermissions } from 'admin/lib/store'
    import Fa from 'svelte-fa'

    export let id: string | undefined
    export let name: string
</script>

<Badge
    href={$adminPermissions.usersEdit && id
        ? `#/manage/users/${id}`
        : undefined}
    color="success"
    class="d-flex align-items-center {$adminTint('user', id)}"
>
    <Fa icon={faUser} class="me-2" />
    <AdminName kind="user" {id} {name} bare />
</Badge>
