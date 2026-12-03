<script lang="ts">
    import { faComputer } from '@fortawesome/free-solid-svg-icons'
    import { Badge } from '@sveltestrap/sveltestrap'
    import AdminName from 'admin/lib/AdminName.svelte'
    import { adminTint } from 'admin/lib/appearanceMarks'
    import { adminPermissions } from 'admin/lib/store'
    import Fa from 'svelte-fa'

    export let id: string | undefined
    export let name: string
</script>

<Badge
    href={$adminPermissions.targetsEdit && id
        ? `#/manage/targets/${id}`
        : undefined}
    color="info"
    class="d-flex align-items-center gap-2 {$adminTint('target', id)}"
>
    <Fa icon={faComputer} />
    <AdminName kind="target" {id} {name} bare />
</Badge>
