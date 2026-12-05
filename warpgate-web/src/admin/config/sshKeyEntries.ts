// Fork: groups Warpgate's SSH client keys by the targets that use them.
// A target selects a key by ID (`auth.keyId`), so renaming a target keeps
// its entry; a target without a key, or whose key was deleted, uses the
// shared (default-flagged) keys, as it does when connecting.
import type { SSHClientKey, Target } from 'admin/lib/api'

export type KeyEntry =
    | {
          kind: 'shared'
          id: string
          keys: SSHClientKey[]
          // Targets that authenticate with the shared keys
          targets: Target[]
      }
    | {
          kind: 'target'
          id: string
          target: Target
          key: SSHClientKey
          // Other targets that use the same key
          alsoUsedBy: Target[]
      }
    | {
          kind: 'unused'
          id: string
          key: SSHClientKey
      }

export const SHARED_ENTRY_ID = 'shared'

// The key a target uses, `null` for the shared keys, `undefined` for a
// target that does not authenticate with Warpgate's own keys
export function selectedKeyId(target: Target): string | null | undefined {
    if (target.options.kind !== 'Ssh') {
        return undefined
    }
    const auth = target.options.auth
    if (auth.kind !== 'PublicKey') {
        return undefined
    }
    return auth.keyId ?? null
}

// When no key is flagged default, the server offers every key; the list
// shows the same set under "Shared"
export function sharedKeys(keys: SSHClientKey[]): SSHClientKey[] {
    const flagged = keys.filter(k => k.isDefault)
    return flagged.length ? flagged : keys
}

export function keyEntries(
    keys: SSHClientKey[],
    targets: Target[],
): KeyEntry[] {
    const byId = new Map(keys.map(k => [k.id, k]))
    const usersOf = new Map<string, Target[]>()
    const onShared: Target[] = []
    for (const target of targets) {
        const keyId = selectedKeyId(target)
        if (keyId === undefined) {
            continue
        }
        if (keyId === null || !byId.has(keyId)) {
            onShared.push(target)
            continue
        }
        usersOf.set(keyId, [...(usersOf.get(keyId) ?? []), target])
    }

    const byName = (a: Target, b: Target) => a.name.localeCompare(b.name)
    const shared = sharedKeys(keys)
    const entries: KeyEntry[] = [
        {
            kind: 'shared',
            id: SHARED_ENTRY_ID,
            keys: shared,
            targets: onShared.sort(byName),
        },
    ]

    const targetEntries: KeyEntry[] = []
    for (const [keyId, users] of usersOf) {
        const key = byId.get(keyId)
        if (!key) {
            continue
        }
        for (const target of users) {
            targetEntries.push({
                kind: 'target',
                id: `target-${target.id}`,
                target,
                key,
                alsoUsedBy: users.filter(t => t.id !== target.id),
            })
        }
    }
    targetEntries.sort((a, b) =>
        a.kind === 'target' && b.kind === 'target'
            ? byName(a.target, b.target)
            : 0,
    )
    entries.push(...targetEntries)

    for (const key of keys) {
        if (!usersOf.has(key.id) && !shared.includes(key)) {
            entries.push({ kind: 'unused', id: `key-${key.id}`, key })
        }
    }
    return entries
}
