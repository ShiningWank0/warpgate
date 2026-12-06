<script lang="ts">
    import AdminName from 'admin/lib/AdminName.svelte'
    import { api, type Role } from 'admin/lib/api'
    import { adminRegion } from 'admin/lib/appearanceMarks'
    import ManagedIcon from 'admin/lib/ManagedIcon.svelte'
    import ItemList, {
        type LoadOptions,
        type PaginatedResponse,
    } from 'common/ItemList.svelte'
    import { compare as naturalCompareFactory } from 'natural-orderby'
    import { from, map, type Observable } from 'rxjs'
    import { link } from 'svelte-spa-router'
    import { adminPermissions } from '../lib/store'

    function getRoles(
        options: LoadOptions,
    ): Observable<PaginatedResponse<Role>> {
        return from(
            api.getRoles({
                search: options.search,
            }),
        ).pipe(
            map(roles => {
                const sorted = roles.sort((a, b) =>
                    naturalCompareFactory()(
                        a.name.toLowerCase(),
                        b.name.toLowerCase(),
                    ),
                )

                return {
                    items: sorted,
                    offset: 0,
                    total: sorted.length,
                }
            }),
        )
    }
</script>

<div class="container-max-md">
    <div class="page-summary-bar">
        <div>
            <h1>roles</h1>
            <div class="text-muted">which targets users can connect to</div>
        </div>
        <a
            class="btn btn-primary ms-auto"
            href="/manage/access-roles/create"
            class:disabled={!$adminPermissions.accessRolesCreate}
            use:link
        >
            Add a role
        </a>
    </div>

    <ItemList load={getRoles} showSearch={true}>
        {#snippet item(role)}
            <a
                class="list-group-item list-group-item-action"
                href="/manage/access-roles/{role.id}"
                use:link
                use:adminRegion={['role', role.id]}
            >
                <div>
                    <strong class="me-auto">
                        <AdminName kind="role" id={role.id} name={role.name} />
                    </strong>
                    {#if role.description}
                        <small class="d-block text-muted">
                            {role.description}
                        </small>
                    {/if}
                </div>
                <ManagedIcon provider={role.provider} class="ms-auto" />
            </a>
        {/snippet}
    </ItemList>
</div>

<style lang="scss">
    .list-group-item {
        display: flex;
        align-items: center;
    }
</style>
