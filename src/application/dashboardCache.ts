import {
  APIError,
  createLocalReq,
  type Payload,
  type PayloadRequest,
  type TypedUser,
} from 'payload'
import { getAuthorization, relationshipID } from '../access/authorization'

const CACHE_MS = 30_000
const MAX_ENTRIES = 100
const caches = new WeakMap<Payload, Map<string, { expires: number; value: Promise<unknown> }>>()

export async function dashboardAggregate<T>(
  options: { payload: Payload; req?: PayloadRequest; user?: TypedUser | null },
  query: unknown,
  load: (req?: PayloadRequest) => Promise<T>,
): Promise<T> {
  const { payload, req, user } = options
  // Requests may carry transactions, scanner principals, or other contextual access rules.
  if (req || !user?.id || user.collection !== 'users') return load()

  const currentUser = await payload.findByID({
    collection: 'users',
    id: user.id,
    depth: 0,
    overrideAccess: true,
    select: { role: true },
  })
  if (!currentUser || relationshipID(currentUser.role) !== relationshipID(user.role))
    throw new APIError('Your role has changed. Reload the dashboard.', 403)
  const authReq = await createLocalReq({ user }, payload)
  const auth = await getAuthorization(authReq)
  const key = JSON.stringify([user.id, auth.isAdmin, [...auth.readableSiteIDs].sort(), query])
  if (key.length > 32_768) return load(authReq)
  let cache = caches.get(payload)
  if (!cache) {
    cache = new Map()
    caches.set(payload, cache)
  }
  const now = Date.now()
  const cached = cache.get(key)
  if (cached && cached.expires > now) return cached.value as Promise<T>
  if (cached) cache.delete(key)
  for (const [entryKey, entry] of cache) if (entry.expires <= now) cache.delete(entryKey)
  if (cache.size >= MAX_ENTRIES) cache.delete(cache.keys().next().value!)
  const value = Promise.resolve().then(() => load(authReq))
  const entry = { expires: now + CACHE_MS, value }
  cache.set(key, entry)
  value.catch(() => {
    if (cache.get(key) === entry) cache.delete(key)
  })
  return value
}
