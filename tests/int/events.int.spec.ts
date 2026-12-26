import { randomUUID } from 'node:crypto'
import net from 'node:net'
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  APIError,
  createLocalReq,
  getPayload,
  type Payload,
  type PayloadRequest,
  type Where,
} from 'payload'

import config from '@/payload.config'
import { getAuthorization } from '../../src/access/authorization'
import { ensureAdminRole } from '../../src/collections/UserRoles'
import {
  acknowledgeAllEvents,
  acknowledgeEvent,
  assertHumanOrigin,
  cleanupExpiredEvents,
  dispatchEventEmail,
  eligibleEventWhere,
  emitEvent,
  EVENT_CLEANUP_TASK,
  listUnacknowledgedEvents,
  readEventConfig,
  scheduleEventCleanup,
  sendTestEmail,
  type EventDocument,
} from '../../src/application/events'
import { EventAcknowledgements } from '../../src/collections/EventAcknowledgements'
import { Events } from '../../src/collections/Events'
import {
  buildAckKey,
  DEFAULT_EVENT_RETENTION_DAYS,
  formatEventEmail,
  normalizeRetentionDays,
  validateEventLink,
} from '../../src/domain/events'

type StoredDoc = Record<string, unknown> & { id: string }

const matchesWhere = (doc: StoredDoc, where?: Where): boolean => {
  if (!where || !Object.keys(where).length) return true
  if (Array.isArray(where.and)) return where.and.every((clause) => matchesWhere(doc, clause))
  if (Array.isArray(where.or)) return where.or.some((clause) => matchesWhere(doc, clause))

  for (const [field, condition] of Object.entries(where)) {
    if (field === 'and' || field === 'or') continue
    const value = doc[field]
    const ops = condition as Record<string, unknown>
    if ('equals' in ops) {
      if (ops.equals === null) {
        if (value !== null && value !== undefined) return false
      } else if (Array.isArray(value)) {
        if (!value.includes(ops.equals)) return false
      } else if (value !== ops.equals) {
        return false
      }
    }
    if ('not_equals' in ops && value === ops.not_equals) return false
    if ('in' in ops && Array.isArray(ops.in)) {
      const allowed = ops.in as unknown[]
      if (Array.isArray(value)) {
        if (!value.some((item) => allowed.includes(item))) return false
      } else if (!allowed.includes(value)) {
        return false
      }
    }
    if ('not_in' in ops && Array.isArray(ops.not_in)) {
      const excluded = ops.not_in as unknown[]
      if (Array.isArray(value)) {
        if (value.some((item) => excluded.includes(item))) return false
      } else if (excluded.includes(value)) {
        return false
      }
    }
    if ('exists' in ops) {
      const exists = value !== undefined && value !== null
      if (Boolean(ops.exists) !== exists) return false
    }
    if ('less_than_equal' in ops) {
      if (typeof value !== 'string' || value > String(ops.less_than_equal)) return false
    }
    if ('greater_than' in ops) {
      if (typeof value !== 'string' || value <= String(ops.greater_than)) return false
    }
  }
  return true
}

const createHarness = () => {
  const store: Record<string, StoredDoc[]> = {
    'audit-logs': [],
    'event-acknowledgements': [],
    events: [],
    'payload-jobs': [],
    sites: [],
    'user-roles': [],
    users: [],
  }
  let settings: Record<string, unknown> = {}
  let idCounter = 1
  let txCounter = 1
  const nextID = (prefix: string) => `${prefix}-${idCounter++}`
  const sendEmail = vi.fn(async (message: Record<string, unknown>) => ({
    messageId: `msg-${idCounter++}-${String(message.to ?? '')}`,
  }))
  const queueJob = vi.fn(async (args: { input: unknown; queue: string; task: string }) => {
    const job: StoredDoc = {
      id: nextID('job'),
      createdAt: new Date().toISOString(),
      input: args.input,
      queue: args.queue,
      taskSlug: args.task,
    }
    store['payload-jobs'].push(job)
    return job
  })
  const logger = { debug: vi.fn(), error: vi.fn(), info: vi.fn(), warn: vi.fn() }

  const makeReq = (
    user?: Record<string, unknown> | null,
    options: {
      body?: string
      context?: Record<string, unknown>
      headers?: Record<string, string>
      method?: string
      routeParams?: Record<string, string>
      url?: string
    } = {},
  ): PayloadRequest => {
    const headers = new Headers(options.headers || {})
    return {
      context: { ...(options.context || {}) },
      headers,
      method: options.method || 'GET',
      payload,
      routeParams: options.routeParams || {},
      text: async () => options.body ?? '',
      url: options.url ?? 'http://localhost:3000/api/events/inbox',
      user: (user ?? null) as PayloadRequest['user'],
    } as unknown as PayloadRequest
  }

  const sortDocs = (docs: StoredDoc[], sort?: string) => {
    if (!sort) return docs
    const desc = sort.startsWith('-')
    const field = desc ? sort.slice(1) : sort
    return [...docs].sort((a, b) => {
      const av = String(a[field] ?? '')
      const bv = String(b[field] ?? '')
      return desc ? bv.localeCompare(av) : av.localeCompare(bv)
    })
  }

  const payload = {
    config: {
      i18n: {
        fallbackLanguage: 'en',
        supportedLanguages: { en: { general: {} } },
        translations: { en: {} },
      },
      localization: false,
    },
    count: vi.fn(async ({ collection, where }: { collection: string; where?: Where }) => {
      const docs = (store[collection] || []).filter((doc) => matchesWhere(doc, where))
      return { totalDocs: docs.length }
    }),
    create: vi.fn(
      async ({
        collection,
        context,
        data,
        req,
      }: {
        collection: string
        context?: Record<string, unknown>
        data: Record<string, unknown>
        req?: PayloadRequest
      }) => {
        let prepared = { ...data }
        const effectiveReq = req ?? makeReq(null, { context })
        if (context) Object.assign(effectiveReq.context, context)
        if (collection === 'events') {
          for (const hook of Events.hooks?.beforeChange || []) {
            prepared = (await hook({
              collection: Events,
              context: effectiveReq.context,
              data: prepared,
              operation: 'create',
              req: effectiveReq,
            } as never)) as Record<string, unknown>
          }
        }
        if (collection === 'event-acknowledgements') {
          const duplicate = store['event-acknowledgements'].some(
            (row) => row.ackKey === prepared.ackKey,
          )
          if (duplicate) {
            throw Object.assign(new Error('E11000 duplicate key error'), { code: 11000 })
          }
        }
        const doc: StoredDoc = {
          createdAt: new Date().toISOString(),
          ...prepared,
          id: (prepared.id as string) || nextID(collection),
        }
        store[collection] ??= []
        store[collection].push(doc)
        if (collection === 'events') {
          for (const hook of Events.hooks?.afterChange || []) {
            await hook({
              collection: Events,
              context: effectiveReq.context,
              doc,
              operation: 'create',
              previousDoc: undefined,
              req: effectiveReq,
            } as never)
          }
        }
        return doc
      },
    ),
    db: {
      beginTransaction: vi.fn(async () => `tx-${txCounter++}`),
      commitTransaction: vi.fn(async () => undefined),
      rollbackTransaction: vi.fn(async () => undefined),
    },
    delete: vi.fn(
      async ({ collection, id, req }: { collection: string; id: string; req?: PayloadRequest }) => {
        const effectiveReq = req ?? makeReq(null)
        if (collection === 'events') {
          for (const hook of Events.hooks?.beforeDelete || []) {
            await hook({
              collection: Events,
              context: effectiveReq.context,
              id,
              req: effectiveReq,
            } as never)
          }
        }
        const rows = store[collection] || []
        const index = rows.findIndex((row) => row.id === id)
        if (index === -1) throw new APIError('Not found', 404)
        const [removed] = rows.splice(index, 1)
        return removed
      },
    ),
    find: vi.fn(
      async ({
        collection,
        limit = 10,
        page = 1,
        pagination = true,
        sort,
        where,
      }: {
        collection: string
        limit?: number
        page?: number
        pagination?: boolean
        sort?: string
        where?: Where
      }) => {
        const filtered = sortDocs(
          (store[collection] || []).filter((doc) => matchesWhere(doc, where)),
          sort,
        )
        const totalDocs = filtered.length
        if (pagination === false) {
          const docs = limit ? filtered.slice(0, limit) : filtered
          return {
            docs,
            hasNextPage: false,
            limit: docs.length,
            page: 1,
            totalDocs,
            totalPages: 1,
          }
        }
        const start = (page - 1) * limit
        const docs = filtered.slice(start, start + limit)
        const totalPages = Math.max(1, Math.ceil(totalDocs / limit))
        return {
          docs,
          hasNextPage: page < totalPages,
          limit,
          page,
          totalDocs,
          totalPages,
        }
      },
    ),
    findByID: vi.fn(
      async ({
        collection,
        disableErrors,
        id,
      }: {
        collection: string
        disableErrors?: boolean
        id: string
      }) => {
        const found = (store[collection] || []).find((row) => row.id === id)
        if (!found) {
          if (disableErrors) return null
          throw new APIError('Not found', 404)
        }
        return found
      },
    ),
    findGlobal: vi.fn(async () => settings),
    jobs: { queue: queueJob },
    logger,
    sendEmail,
    update: vi.fn(
      async ({
        collection,
        context,
        data,
        id,
        req,
      }: {
        collection: string
        context?: Record<string, unknown>
        data: Record<string, unknown>
        id: string
        req?: PayloadRequest
      }) => {
        const rows = store[collection] || []
        const existing = rows.find((row) => row.id === id)
        if (!existing) throw new APIError('Not found', 404)
        const effectiveReq = req ?? makeReq(null, { context })
        if (context) Object.assign(effectiveReq.context, context)
        let prepared = { ...data }
        if (collection === 'events') {
          for (const hook of Events.hooks?.beforeChange || []) {
            prepared = (await hook({
              collection: Events,
              context: effectiveReq.context,
              data: prepared,
              operation: 'update',
              originalDoc: existing,
              req: effectiveReq,
            } as never)) as Record<string, unknown>
          }
        }
        Object.assign(existing, prepared)
        return existing
      },
    ),
  } as unknown as Payload

  return {
    logger,
    makeReq,
    payload,
    queueJob,
    sendEmail,
    setSettings: (next: Record<string, unknown>) => {
      settings = next
    },
    store,
  }
}

describe('events domain helpers', () => {
  it('builds deterministic acknowledgement keys and validates links and retention', () => {
    expect(buildAckKey('ev-1', 'user-2')).toBe('ev-1:user-2')

    expect(validateEventLink(undefined)).toBe(true)
    expect(validateEventLink('')).toBe(true)
    expect(validateEventLink('   ')).toBe(true)
    expect(validateEventLink('/admin/collections/assets/123')).toBe(true)
    expect(validateEventLink(123)).toMatch(/relative path/i)
    expect(validateEventLink(`/${'a'.repeat(1025)}`)).toMatch(/1,024/)
    expect(validateEventLink('https://evil.example/phish')).toMatch(/relative path/i)
    expect(validateEventLink('//evil.example/phish')).toMatch(/relative path/i)
    expect(validateEventLink('/\\evil')).toMatch(/relative path/i)
    expect(validateEventLink('/admin\r\nInjected')).toMatch(/control characters/i)

    expect(normalizeRetentionDays(undefined)).toBe(DEFAULT_EVENT_RETENTION_DAYS)
    expect(normalizeRetentionDays(null)).toBe(14)
    expect(normalizeRetentionDays(1)).toBe(1)
    expect(normalizeRetentionDays(3650)).toBe(3650)
    expect(() => normalizeRetentionDays(0)).toThrow(/1 to 3650/)
    expect(() => normalizeRetentionDays(3651)).toThrow(/1 to 3650/)
    expect(() => normalizeRetentionDays(14.5)).toThrow(/1 to 3650/)
    expect(() => normalizeRetentionDays('14')).toThrow(/1 to 3650/)
  })

  it('formats event emails with header sanitization and HTML escaping', () => {
    const withPublic = formatEventEmail(
      {
        category: 'security',
        createdAt: '2026-12-26T10:00:00.000Z',
        link: '/admin/collections/assets/abc?tab=security',
        message: 'Check <script>alert("xss")</script> & \'quotes\'',
        severity: 'critical',
        title: 'Critical alert\r\nBcc: attacker@evil.test',
      },
      'https://otserver.example',
    )
    expect(withPublic.subject).toBe('[OTserver CRITICAL] Critical alert Bcc: attacker@evil.test')
    expect(withPublic.subject).not.toMatch(/[\r\n]/)
    expect(withPublic.html).toContain('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;')
    expect(withPublic.html).toContain('&amp; &#39;quotes&#39;')
    expect(withPublic.html).toContain(
      'href="https://otserver.example/admin/collections/assets/abc?tab=security"',
    )
    expect(withPublic.text).toContain(
      'Open in OTserver: https://otserver.example/admin/collections/assets/abc?tab=security',
    )

    const withoutPublic = formatEventEmail(
      {
        link: '/admin/otters',
        message: 'Scanner offline',
        title: 'Scanner alert',
      },
      'javascript:alert(1)',
    )
    expect(withoutPublic.subject).toBe('[OTserver INFO] Scanner alert')
    expect(withoutPublic.html).not.toContain('href=')
    expect(withoutPublic.html).toContain('Path: /admin/otters')
    expect(withoutPublic.text).toContain('Path: /admin/otters')

    const noLink = formatEventEmail({ message: 'Plain message', title: 'Notice' }, 'not a url')
    expect(noLink.html).not.toContain('Path:')
    expect(noLink.text).not.toContain('Open in OTserver:')
  })
})

describe('events core service, access control, endpoints, retention, and email dispatch', () => {
  const originalPublicURL = process.env.OTSERVER_PUBLIC_URL
  const originalNodeEnv = process.env.NODE_ENV

  beforeEach(() => {
    vi.clearAllMocks()
    delete process.env.OTSERVER_PUBLIC_URL
  })

  afterEach(() => {
    if (originalPublicURL === undefined) delete process.env.OTSERVER_PUBLIC_URL
    else process.env.OTSERVER_PUBLIC_URL = originalPublicURL
    ;(process.env as Record<string, string | undefined>).NODE_ENV = originalNodeEnv
  })

  const seedTopology = (h: ReturnType<typeof createHarness>) => {
    h.store.sites.push(
      { id: 'site-root', name: 'Plant A', parent: null },
      { id: 'site-child', name: 'Line 1', parent: 'site-root' },
      { id: 'site-other', name: 'Plant B', parent: null },
    )
    h.store['user-roles'].push(
      {
        id: 'role-admin',
        name: 'Admin',
        isAdmin: true,
        alertCategories: [],
        emailAlerts: true,
        permissions: [],
      },
      {
        id: 'role-ops-a',
        name: 'Operators Plant A',
        isAdmin: false,
        alertCategories: ['otter', 'import'],
        emailAlerts: true,
        permissions: [{ site: 'site-root', access: 'read' }],
      },
      {
        id: 'role-ops-b',
        name: 'Operators Plant B',
        isAdmin: false,
        alertCategories: ['otter'],
        emailAlerts: false,
        permissions: [{ site: 'site-other', access: 'read' }],
      },
      {
        id: 'role-security',
        name: 'Security',
        isAdmin: false,
        alertCategories: ['security'],
        emailAlerts: true,
        permissions: [{ site: 'site-child', access: 'read-write' }],
      },
    )
    const admin = {
      collection: 'users',
      email: 'admin@example.test',
      id: 'user-admin',
      role: 'role-admin',
    }
    const opA1 = {
      collection: 'users',
      email: 'op-a1@example.test',
      id: 'user-op-a1',
      role: 'role-ops-a',
    }
    const opA2 = {
      collection: 'users',
      email: 'op-a2@example.test',
      id: 'user-op-a2',
      role: 'role-ops-a',
    }
    const opB = {
      collection: 'users',
      email: 'op-b@example.test',
      id: 'user-op-b',
      role: 'role-ops-b',
    }
    const sec = {
      collection: 'users',
      email: 'sec@example.test',
      id: 'user-sec',
      role: 'role-security',
    }
    h.store.users.push(admin, opA1, opA2, opB, sec)
    return { admin, opA1, opA2, opB, sec }
  }

  it('exposes roleID in authorization and enforces collection access rules', async () => {
    const h = createHarness()
    const { admin, opA1 } = seedTopology(h)

    const adminAuth = await getAuthorization(h.makeReq(admin))
    expect(adminAuth).toMatchObject({ isAdmin: true, roleID: 'role-admin' })

    const opAuth = await getAuthorization(h.makeReq(opA1))
    expect(opAuth).toMatchObject({
      isAdmin: false,
      roleID: 'role-ops-a',
      readableSiteIDs: ['site-root', 'site-child'],
    })

    const scannerReq = h.makeReq(admin, {
      context: { otterScannerID: 'scanner-1', otterScannerSiteID: 'site-root' },
    })
    expect((await getAuthorization(scannerReq)).roleID).toBeNull()
    expect(await eligibleEventWhere(scannerReq)).toBe(false)
    expect(await EventAcknowledgements.access!.read!({ req: scannerReq } as never)).toBe(false)
    expect(
      await EventAcknowledgements.access!.read!({
        req: h.makeReq({ collection: 'payload-mcp-api-keys', id: 'mcp-1' }),
      } as never),
    ).toBe(false)
    expect(await EventAcknowledgements.access!.read!({ req: h.makeReq(admin) } as never)).toBe(true)
    expect(await EventAcknowledgements.access!.read!({ req: h.makeReq(opA1) } as never)).toEqual({
      user: { equals: 'user-op-a1' },
    })
    expect(EventAcknowledgements.access!.create!({} as never)).toBe(false)
    expect(EventAcknowledgements.access!.update!({} as never)).toBe(false)
    expect(EventAcknowledgements.access!.delete!({} as never)).toBe(false)

    expect(await Events.access!.read!({ req: h.makeReq(admin) } as never)).toBe(true)
    expect(await Events.access!.read!({ req: h.makeReq(opA1) } as never)).toEqual(
      await eligibleEventWhere(h.makeReq(opA1), { forBell: false }),
    )
    expect(Events.access!.update!({} as never)).toBe(false)
    expect(Events.access!.delete!({} as never)).toBe(false)
  })

  it('supports role-based targeting, auto-subscription, site scoping, and multi-user independent acknowledgements', async () => {
    const h = createHarness()
    const { admin, opA1, opA2, opB, sec } = seedTopology(h)

    // 1. Auto-resolved role subscription for 'otter' -> Admin + Ops A + Ops B, scoped to site-child
    const evOtter = await emitEvent(h.payload, {
      category: 'otter',
      eventKey: 'otter.scanner.offline',
      link: '/admin/otters',
      message: 'Scanner 1 missed heartbeats.',
      severity: 'warning',
      site: 'site-child',
      title: 'Scanner offline',
    })
    expect(evOtter.targetRoles).toEqual(
      expect.arrayContaining(['role-admin', 'role-ops-a', 'role-ops-b']),
    )
    expect(evOtter.targetRoles).not.toContain('role-security')

    // 2. Admin-only event
    const evAdmin = await emitEvent(h.payload, {
      audience: 'admins',
      category: 'system',
      message: 'Maintenance worker restarted.',
      severity: 'info',
      title: 'System notice',
    })

    // 3. Explicit role-targeted event for Security only
    const evSec = await emitEvent(h.payload, {
      audience: 'roles',
      category: 'security',
      message: 'Critical CVE matched.',
      severity: 'critical',
      site: 'site-child',
      targetRoles: ['role-security'],
      title: 'Critical CVE',
    })

    // 4. Broadcast event (no site)
    const evAll = await emitEvent(h.payload, {
      audience: 'all',
      category: 'system',
      message: 'Scheduled downtime Sunday.',
      title: 'Maintenance window',
    })

    // Admin bell sees otter (role-admin auto-included), admin-only, and all — NOT security-only!
    const adminInbox = await listUnacknowledgedEvents(h.makeReq(admin))
    expect(adminInbox.unreadCount).toBe(3)
    expect(adminInbox.events.map((e) => e.id).sort()).toEqual(
      [evAdmin.id, evAll.id, evOtter.id].sort(),
    )

    // Ops A1 & Ops A2 (site-root covers site-child!) both see otter + all
    const opA1Inbox = await listUnacknowledgedEvents(h.makeReq(opA1))
    const opA2Inbox = await listUnacknowledgedEvents(h.makeReq(opA2))
    expect(opA1Inbox.events.map((e) => e.id).sort()).toEqual([evAll.id, evOtter.id].sort())
    expect(opA2Inbox.events.map((e) => e.id).sort()).toEqual([evAll.id, evOtter.id].sort())

    // Ops B is subscribed to 'otter', but has NO read access to site-child -> sees only evAll!
    const opBInbox = await listUnacknowledgedEvents(h.makeReq(opB))
    expect(opBInbox.events.map((e) => e.id)).toEqual([evAll.id])

    // Security sees evSec + evAll
    const secInbox = await listUnacknowledgedEvents(h.makeReq(sec))
    expect(secInbox.events.map((e) => e.id).sort()).toEqual([evAll.id, evSec.id].sort())

    // Multi-user independence: Ops A1 acknowledges evOtter -> disappears for A1, remains for A2!
    const ack1 = await acknowledgeEvent(h.makeReq(opA1), evOtter.id)
    expect(ack1).toEqual({ acknowledged: true, id: evOtter.id, unreadCount: 1 })
    expect((await listUnacknowledgedEvents(h.makeReq(opA1))).events.map((e) => e.id)).toEqual([
      evAll.id,
    ])
    expect(
      (await listUnacknowledgedEvents(h.makeReq(opA2))).events.map((e) => e.id).sort(),
    ).toEqual([evAll.id, evOtter.id].sort())

    // Idempotent duplicate ack by Ops A1
    const ackDup = await acknowledgeEvent(h.makeReq(opA1), evOtter.id)
    expect(ackDup).toEqual({ acknowledged: true, id: evOtter.id, unreadCount: 1 })

    // Duplicate key race (11000) is also handled idempotently
    const origFind = h.payload.find
    let skipOnce = true
    h.payload.find = vi.fn(async (args: Record<string, unknown>) => {
      if (args.collection === 'event-acknowledgements' && skipOnce && args.limit === 1) {
        skipOnce = false
        return { docs: [], hasNextPage: false, limit: 1, page: 1, totalDocs: 0, totalPages: 1 }
      }
      return origFind(args as never)
    }) as never
    await expect(acknowledgeEvent(h.makeReq(opA1), evOtter.id)).resolves.toEqual({
      acknowledged: true,
      id: evOtter.id,
      unreadCount: 1,
    })
    h.payload.find = origFind

    // Non-admin cannot acknowledge inaccessible event (404)
    await expect(acknowledgeEvent(h.makeReq(opB), evOtter.id)).rejects.toMatchObject({
      status: 404,
    })
    await expect(acknowledgeEvent(h.makeReq(opA1), evAdmin.id)).rejects.toMatchObject({
      status: 404,
    })
    await expect(acknowledgeEvent(h.makeReq(opA1), '   ')).rejects.toMatchObject({ status: 400 })
  })

  it('acknowledges all events with optional before cutoff and validates REST endpoints & same-origin', async () => {
    const h = createHarness()
    const { admin, opA1 } = seedTopology(h)

    const e1 = await emitEvent(h.payload, {
      audience: 'all',
      message: 'First',
      title: 'Older event',
    })
    e1.createdAt = '2026-12-20T00:00:00.000Z'
    const e2 = await emitEvent(h.payload, {
      audience: 'all',
      message: 'Second',
      title: 'Newer event',
    })
    e2.createdAt = '2026-12-25T00:00:00.000Z'

    const endpoints = Array.isArray(Events.endpoints) ? Events.endpoints : []
    const inboxEndpoint = endpoints.find((ep) => ep.path === '/inbox')!
    const ackOneEndpoint = endpoints.find((ep) => ep.path === '/:id/acknowledge')!
    const ackAllEndpoint = endpoints.find((ep) => ep.path === '/acknowledge-all')!

    // Auth rejections
    await expect(inboxEndpoint.handler(h.makeReq(null))).rejects.toMatchObject({ status: 401 })
    await expect(
      inboxEndpoint.handler(
        h.makeReq(opA1, {
          context: { otterScannerID: 'scanner-1', otterScannerSiteID: 'site-root' },
        }),
      ),
    ).rejects.toMatchObject({ status: 403 })
    await expect(
      inboxEndpoint.handler(h.makeReq({ collection: 'payload-mcp-api-keys', id: 'mcp-1' })),
    ).rejects.toMatchObject({ status: 403 })
    await expect(
      inboxEndpoint.handler(h.makeReq({ collection: 'other', id: 'x' })),
    ).rejects.toMatchObject({ status: 403 })

    // GET /inbox pagination + Cache-Control header
    const inboxRes = await inboxEndpoint.handler(
      h.makeReq(opA1, { url: 'http://localhost:3000/api/events/inbox?limit=1&page=1' }),
    )
    expect(inboxRes.headers.get('cache-control')).toBe('private, no-store')
    const inboxJson = await inboxRes.json()
    expect(inboxJson).toMatchObject({
      hasNextPage: true,
      limit: 1,
      page: 1,
      totalDocs: 2,
      unreadCount: 2,
    })
    expect(inboxJson.events).toHaveLength(1)

    // Same-origin checks on POST mutations
    await expect(
      ackOneEndpoint.handler(h.makeReq(opA1, { method: 'POST', routeParams: { id: e1.id } })),
    ).rejects.toMatchObject({ status: 403 })
    await expect(
      ackOneEndpoint.handler(
        h.makeReq(opA1, {
          headers: { origin: 'https://evil.example' },
          method: 'POST',
          routeParams: { id: e1.id },
        }),
      ),
    ).rejects.toMatchObject({ status: 403 })
    await expect(
      assertHumanOrigin(
        h.makeReq(opA1, {
          headers: { origin: 'not-a-url' },
          url: 'http://localhost:3000/api/events/acknowledge-all',
        }),
      ),
    ).rejects.toMatchObject({ status: 403 })
    // Loopback alias 127.0.0.1 vs localhost on same port passes
    await expect(
      assertHumanOrigin(
        h.makeReq(opA1, {
          headers: { origin: 'http://127.0.0.1:3000' },
          url: 'http://localhost:3000/api/events/acknowledge-all',
        }),
      ),
    ).resolves.toBeUndefined()
    // Configured controller URL passes even with forwarded host
    h.setSettings({ controllerURL: 'https://ot.example.com' })
    await expect(
      assertHumanOrigin(
        h.makeReq(opA1, {
          headers: {
            'x-forwarded-host': 'internal.local',
            'x-forwarded-proto': 'https',
            origin: 'https://ot.example.com',
          },
          url: 'http://127.0.0.1:3000/api/events/acknowledge-all',
        }),
      ),
    ).resolves.toBeUndefined()

    // Invalid route param & invalid bodies on acknowledge-all
    const sameOriginHeaders = { origin: 'http://localhost:3000' }
    await expect(
      ackOneEndpoint.handler(
        h.makeReq(opA1, { headers: sameOriginHeaders, method: 'POST', routeParams: {} }),
      ),
    ).rejects.toMatchObject({ status: 400 })
    await expect(
      ackAllEndpoint.handler(
        h.makeReq(opA1, { body: '{bad json', headers: sameOriginHeaders, method: 'POST' }),
      ),
    ).rejects.toMatchObject({ status: 400 })
    await expect(
      ackAllEndpoint.handler(
        h.makeReq(opA1, { body: '[]', headers: sameOriginHeaders, method: 'POST' }),
      ),
    ).rejects.toMatchObject({ status: 400 })
    await expect(
      ackAllEndpoint.handler(
        h.makeReq(opA1, { body: '{"before":123}', headers: sameOriginHeaders, method: 'POST' }),
      ),
    ).rejects.toMatchObject({ status: 400 })
    await expect(
      ackAllEndpoint.handler(
        h.makeReq(opA1, {
          body: '{"before":"not-a-date"}',
          headers: sameOriginHeaders,
          method: 'POST',
        }),
      ),
    ).rejects.toMatchObject({ status: 400 })

    // Acknowledge all before 2026-12-22 -> only e1 acknowledged, e2 remains unread!
    const partialRes = await ackAllEndpoint.handler(
      h.makeReq(opA1, {
        body: JSON.stringify({ before: '2026-12-22T00:00:00.000Z' }),
        headers: sameOriginHeaders,
        method: 'POST',
      }),
    )
    expect(await partialRes.json()).toEqual({ acknowledgedCount: 1, unreadCount: 1 })

    // Acknowledge remaining via empty body
    const restRes = await ackAllEndpoint.handler(
      h.makeReq(opA1, { body: '', headers: sameOriginHeaders, method: 'POST' }),
    )
    expect(await restRes.json()).toEqual({ acknowledgedCount: 1, unreadCount: 0 })

    // Admin still has both unread
    const adminAckAll = await acknowledgeAllEvents(h.makeReq(admin))
    expect(adminAckAll).toEqual({ acknowledgedCount: 2, unreadCount: 0 })
  })

  it('cleans up expired events using configurable retention (default 14 days), cascades acks, and schedules daily cleanup', async () => {
    const h = createHarness()
    const { admin, opA1 } = seedTopology(h)

    const now = Date.now()
    const oldEvent = await emitEvent(h.payload, {
      audience: 'all',
      message: 'Expired',
      title: 'Old event',
    })
    oldEvent.createdAt = new Date(now - 20 * 86_400_000).toISOString()

    const midEvent = await emitEvent(h.payload, {
      audience: 'all',
      message: 'Five days old',
      title: 'Mid event',
    })
    midEvent.createdAt = new Date(now - 5 * 86_400_000).toISOString()

    const freshEvent = await emitEvent(h.payload, {
      audience: 'all',
      message: 'Just happened',
      title: 'Fresh event',
    })
    freshEvent.createdAt = new Date(now - 1 * 86_400_000).toISOString()

    // Acknowledge old and fresh events
    await acknowledgeEvent(h.makeReq(admin), oldEvent.id)
    await acknowledgeEvent(h.makeReq(opA1), oldEvent.id)
    await acknowledgeEvent(h.makeReq(admin), freshEvent.id)
    expect(h.store['event-acknowledgements']).toHaveLength(3)

    // Default 14-day retention removes only oldEvent + its 2 acknowledgements
    const firstCleanup = await cleanupExpiredEvents(h.payload)
    expect(firstCleanup).toMatchObject({ deletedEvents: 1, retentionDays: 14 })
    expect(h.store.events.map((e) => e.id).sort()).toEqual([freshEvent.id, midEvent.id].sort())
    expect(h.store['event-acknowledgements']).toHaveLength(1)
    expect(h.store['event-acknowledgements'][0].event).toBe(freshEvent.id)

    // Configure 3-day retention -> deletes midEvent, preserves freshEvent
    h.setSettings({ events: { retentionDays: 3 } })
    const secondCleanup = await cleanupExpiredEvents(h.payload)
    expect(secondCleanup).toMatchObject({ deletedEvents: 1, retentionDays: 3 })
    expect(h.store.events.map((e) => e.id)).toEqual([freshEvent.id])

    // Daily scheduler: queues when none exist, skips while pending, skips when completed <24h, queues again after 24h
    await scheduleEventCleanup(h.payload)
    expect(h.queueJob).toHaveBeenCalledTimes(1)
    expect(h.queueJob).toHaveBeenCalledWith(
      expect.objectContaining({
        input: { version: 1 },
        queue: 'maintenance',
        task: EVENT_CLEANUP_TASK,
      }),
    )

    // Pending job prevents duplicate
    await scheduleEventCleanup(h.payload)
    expect(h.queueJob).toHaveBeenCalledTimes(1)

    // Mark completed recently -> still skipped
    h.store['payload-jobs'][0].completedAt = new Date().toISOString()
    await scheduleEventCleanup(h.payload)
    expect(h.queueJob).toHaveBeenCalledTimes(1)

    // Mark completed >24h ago -> queues again
    h.store['payload-jobs'][0].createdAt = new Date(Date.now() - 25 * 3600_000).toISOString()
    await scheduleEventCleanup(h.payload)
    expect(h.queueJob).toHaveBeenCalledTimes(2)
  })

  it('hooks into Payload email system, respects disabled default, role emailAlerts, site scope, and test-email endpoint', async () => {
    const h = createHarness()
    const { admin, opA1 } = seedTopology(h)
    h.store.users.push({
      collection: 'users',
      email: 'otter-1@otter.invalid',
      id: 'user-scanner-synthetic',
      role: 'role-ops-a',
    })

    // 1. Disabled by default: emitEvent does NOT call sendEmail; test-email returns 400
    expect(await readEventConfig(h.payload)).toMatchObject({
      emailConfigured: false,
      emailEnabled: false,
      retentionDays: 14,
    })
    await emitEvent(h.payload, {
      audience: 'all',
      message: 'No email expected',
      title: 'Silent event',
    })
    expect(h.sendEmail).not.toHaveBeenCalled()

    const endpoints = Array.isArray(Events.endpoints) ? Events.endpoints : []
    const testEmailEndpoint = endpoints.find((ep) => ep.path === '/test-email')!
    const headers = { origin: 'http://localhost:3000' }

    // Non-admin rejected on /test-email
    await expect(
      testEmailEndpoint.handler(h.makeReq(opA1, { headers, method: 'POST' })),
    ).rejects.toMatchObject({ status: 403 })

    // Disabled -> 400
    const disabledRes = await testEmailEndpoint.handler(
      h.makeReq(admin, { headers, method: 'POST' }),
    )
    expect(disabledRes.status).toBe(400)
    expect(await disabledRes.json()).toMatchObject({ sent: false })

    // Enabled but missing SMTP host/fromAddress -> 400
    h.setSettings({ email: { enabled: true } })
    const unconfiguredRes = await testEmailEndpoint.handler(
      h.makeReq(admin, { headers, method: 'POST' }),
    )
    expect(unconfiguredRes.status).toBe(400)

    // Enabled and configured
    h.setSettings({
      controllerURL: 'https://ot.example.com',
      email: { enabled: true, fromAddress: 'alerts@ot.example.com', host: 'smtp.ot.example.com' },
    })

    // Emit event on site-child targeting role-admin, role-ops-a (emailAlerts: true, has site-root), role-ops-b (emailAlerts: false, no site-child)
    // Partial failure on one recipient must NOT throw or abort emitEvent!
    h.sendEmail.mockImplementationOnce(async () => {
      throw new Error('temporary smtp glitch')
    })
    const emailedEvent = await emitEvent(h.payload, {
      audience: 'roles',
      category: 'otter',
      link: '/admin/otters',
      message: 'Link down on Line 1',
      severity: 'critical',
      site: 'site-child',
      targetRoles: ['role-admin', 'role-ops-a', 'role-ops-b'],
      title: 'Line 1 scanner alert',
    })
    // Recipients: admin@example.test, op-a1@example.test, op-a2@example.test (NOT op-b, NOT *.invalid)
    const sentTo = h.sendEmail.mock.calls.map(([msg]) => String(msg?.to)).sort()
    expect(sentTo).toEqual(['admin@example.test', 'op-a1@example.test', 'op-a2@example.test'])
    expect(emailedEvent.emailDispatchedAt).toEqual(expect.any(String))
    expect(h.logger.warn).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'events.email-delivery-failed', eventID: emailedEvent.id }),
    )

    // Admin-only event emails only Admin
    h.sendEmail.mockClear()
    const adminEvent = await emitEvent(h.payload, {
      audience: 'admins',
      message: 'Admin notice',
      title: 'Admin only',
    })
    expect(h.sendEmail).toHaveBeenCalledTimes(1)
    expect(h.sendEmail).toHaveBeenCalledWith(expect.objectContaining({ to: 'admin@example.test' }))
    expect(adminEvent.emailDispatchedAt).toEqual(expect.any(String))

    // Direct collection create triggers afterChange email dispatch hook
    h.sendEmail.mockClear()
    await h.payload.create({
      collection: 'events' as never,
      data: {
        audience: 'admins',
        category: 'system',
        message: 'Created via admin UI',
        severity: 'info',
        title: 'Manual announcement',
      } as never,
    })
    expect(h.sendEmail).toHaveBeenCalledTimes(1)

    // Unknown site returns 0 sent
    h.sendEmail.mockClear()
    const orphanDispatch = await dispatchEventEmail(h.payload, {
      ...(adminEvent as EventDocument),
      audience: 'all',
      site: 'missing-site',
    })
    expect(orphanDispatch).toEqual({ attempted: 0, failed: 0, sent: 0, skipped: false })

    // POST /test-email success + audit log
    h.sendEmail.mockClear()
    const okRes = await testEmailEndpoint.handler(h.makeReq(admin, { headers, method: 'POST' }))
    expect(okRes.status).toBe(200)
    expect(await okRes.json()).toEqual({ sent: true, to: 'admin@example.test' })
    expect(h.store['audit-logs']).toHaveLength(1)

    // POST /test-email adapter returns skipped -> 400
    h.sendEmail.mockResolvedValueOnce({ skipped: true } as never)
    const skippedRes = await sendTestEmail(h.makeReq(admin, { headers, method: 'POST' }))
    expect(skippedRes.status).toBe(400)

    // POST /test-email SMTP error -> 502
    h.sendEmail.mockRejectedValueOnce(new Error('ECONNREFUSED'))
    const failRes = await sendTestEmail(h.makeReq(admin, { headers, method: 'POST' }))
    expect(failRes.status).toBe(502)
    expect(failRes.body.sent).toBe(false)

    // Admin with no email -> 400
    const noEmailRes = await sendTestEmail(
      h.makeReq({ ...admin, email: '' }, { headers, method: 'POST' }),
    )
    expect(noEmailRes.status).toBe(400)
  })

  it('validates emitEvent inputs and beforeChange hook errors', async () => {
    const h = createHarness()
    seedTopology(h)

    await expect(emitEvent(h.payload, { message: 'Body', title: '   ' })).rejects.toMatchObject({
      status: 400,
    })
    await expect(emitEvent(h.payload, { message: '   ', title: 'Title' })).rejects.toMatchObject({
      status: 400,
    })
    await expect(
      emitEvent(h.payload, { category: 'invalid' as never, message: 'Body', title: 'Title' }),
    ).rejects.toMatchObject({ status: 400 })
    await expect(
      emitEvent(h.payload, { severity: 'invalid' as never, message: 'Body', title: 'Title' }),
    ).rejects.toMatchObject({ status: 400 })
    await expect(
      emitEvent(h.payload, { audience: 'invalid' as never, message: 'Body', title: 'Title' }),
    ).rejects.toMatchObject({ status: 400 })
    await expect(
      emitEvent(h.payload, { link: 'https://evil.test', message: 'Body', title: 'Title' }),
    ).rejects.toMatchObject({ status: 400 })
    await expect(
      emitEvent(h.payload, { eventKey: 'k'.repeat(121), message: 'Body', title: 'Title' }),
    ).rejects.toMatchObject({ status: 400 })

    // No roles in DB for role-targeted event fails validation
    h.store['user-roles'].length = 0
    await expect(
      emitEvent(h.payload, { audience: 'roles', message: 'Body', title: 'Title' }),
    ).rejects.toMatchObject({ status: 400 })
  })

  it('covers collection field helpers, endpoint happy paths, and defensive error branches', async () => {
    const h = createHarness()
    const { admin, opA1 } = seedTopology(h)

    // Field conditions, defaults, and internal field access
    const targetRolesField = Events.fields.find((f) => 'name' in f && f.name === 'targetRoles') as {
      admin?: { condition?: (data: Record<string, unknown>) => boolean }
    }
    expect(targetRolesField.admin?.condition?.({})).toBe(true)
    expect(targetRolesField.admin?.condition?.({ audience: 'roles' })).toBe(true)
    expect(targetRolesField.admin?.condition?.({ audience: 'admins' })).toBe(false)

    const emailDispatchedField = Events.fields.find(
      (f) => 'name' in f && f.name === 'emailDispatchedAt',
    ) as { access?: { create?: () => boolean; update?: () => boolean } }
    expect(emailDispatchedField.access?.create?.()).toBe(false)
    expect(emailDispatchedField.access?.update?.()).toBe(false)

    const ackAtField = EventAcknowledgements.fields.find(
      (f) => 'name' in f && f.name === 'acknowledgedAt',
    ) as { defaultValue?: () => string }
    expect(ackAtField.defaultValue?.()).toMatch(/^\d{4}-\d{2}-\d{2}T/)

    // emitEvent with optional metadata, source fields, and sendEmail: false
    const ev = await emitEvent(
      h.payload,
      {
        audience: 'roles',
        category: 'inventory',
        eventKey: 'asset.updated',
        link: '/admin/collections/assets/a1',
        message: 'Asset changed.',
        metadata: { assetID: 'a1' },
        sendEmail: false,
        severity: 'warning',
        sourceCollection: 'assets',
        sourceDocumentID: 'a1',
        targetRoles: ['role-ops-a'],
        title: 'Asset updated',
      },
      h.makeReq(admin),
    )
    expect(ev.metadata).toEqual({ assetID: 'a1' })
    expect(ev.sourceCollection).toBe('assets')
    expect(ev.sourceDocumentID).toBe('a1')

    // POST /:id/acknowledge happy path via endpoint handler
    const endpoints = Array.isArray(Events.endpoints) ? Events.endpoints : []
    const ackOneEndpoint = endpoints.find((ep) => ep.path === '/:id/acknowledge')!
    const inboxEndpoint = endpoints.find((ep) => ep.path === '/inbox')!
    const ackRes = await ackOneEndpoint.handler(
      h.makeReq(opA1, {
        headers: { origin: 'http://localhost:3000' },
        method: 'POST',
        routeParams: { id: ev.id },
      }),
    )
    expect(ackRes.status).toBe(200)
    expect(await ackRes.json()).toEqual({ acknowledged: true, id: ev.id, unreadCount: 0 })

    // GET /inbox with invalid/missing query params falls back to defaults
    const defaultInbox = await inboxEndpoint.handler(
      h.makeReq(opA1, { url: 'http://localhost:3000/api/events/inbox?limit=-5&page=abc' }),
    )
    expect(await defaultInbox.json()).toMatchObject({ limit: 25, page: 1, unreadCount: 0 })

    // assertHumanOrigin with malformed controllerURL, malformed proxy header, and production mode
    h.setSettings({ controllerURL: 'not a url' })
    ;(process.env as Record<string, string | undefined>).NODE_ENV = 'production'
    await expect(
      assertHumanOrigin(
        h.makeReq(opA1, {
          headers: {
            'x-forwarded-host': 'bad host name',
            'x-forwarded-proto': 'https',
            origin: 'http://localhost:3000',
          },
          url: 'http://localhost:3000/api/events/acknowledge-all',
        }),
      ),
    ).resolves.toBeUndefined()

    // Non-duplicate create errors propagate from acknowledgeEvent & acknowledgeAllEvents
    const ev2 = await emitEvent(h.payload, {
      audience: 'all',
      message: 'Another event',
      title: 'Second',
    })
    const origCreate = h.payload.create
    h.payload.create = vi.fn(async (args: Record<string, unknown>) => {
      if (args.collection === 'event-acknowledgements') throw new Error('disk full')
      return origCreate(args as never)
    }) as never
    await expect(acknowledgeEvent(h.makeReq(opA1), ev2.id)).rejects.toThrow('disk full')
    await expect(acknowledgeAllEvents(h.makeReq(opA1))).rejects.toThrow('disk full')

    // Duplicate key error in acknowledgeAllEvents is swallowed cleanly
    h.payload.create = vi.fn(async (args: Record<string, unknown>) => {
      if (args.collection === 'event-acknowledgements')
        throw Object.assign(new Error('E11000 duplicate key'), { code: 11000 })
      return origCreate(args as never)
    }) as never
    expect(await acknowledgeAllEvents(h.makeReq(opA1))).toEqual({
      acknowledgedCount: 0,
      unreadCount: 1,
    })
    h.payload.create = origCreate

    // dispatchEventEmail edge branches: empty targetRoles, no emailAlerts roles, no users, skipped send, timestamp update failure
    h.setSettings({
      email: { enabled: true, fromAddress: 'alerts@ot.example.com', host: 'smtp.ot.example.com' },
    })
    expect(
      await dispatchEventEmail(h.payload, {
        ...(ev2 as EventDocument),
        audience: 'roles',
        targetRoles: [],
      }),
    ).toEqual({ attempted: 0, failed: 0, sent: 0, skipped: false })

    // Role with emailAlerts: false -> 0 eligible roles
    expect(
      await dispatchEventEmail(h.payload, {
        ...(ev2 as EventDocument),
        audience: 'roles',
        targetRoles: ['role-ops-b'],
      }),
    ).toEqual({ attempted: 0, failed: 0, sent: 0, skipped: false })

    // Role with no users -> 0 recipients
    h.store['user-roles'].push({
      id: 'role-empty',
      name: 'Empty',
      isAdmin: false,
      emailAlerts: true,
      permissions: [],
    })
    expect(
      await dispatchEventEmail(h.payload, {
        ...(ev2 as EventDocument),
        audience: 'roles',
        targetRoles: ['role-empty'],
      }),
    ).toEqual({ attempted: 0, failed: 0, sent: 0, skipped: false })

    // sendEmail returns skipped -> sent stays 0
    h.sendEmail.mockResolvedValueOnce({ skipped: true } as never)
    expect(
      await dispatchEventEmail(h.payload, { ...(ev2 as EventDocument), audience: 'admins' }),
    ).toEqual({ attempted: 1, failed: 0, sent: 0, skipped: false })

    // emailDispatchedAt update error is logged and swallowed
    const origUpdate = h.payload.update
    h.payload.update = vi.fn(async () => {
      throw new Error('update failed')
    }) as never
    expect(
      await dispatchEventEmail(h.payload, { ...(ev2 as EventDocument), audience: 'admins' }),
    ).toEqual({ attempted: 1, failed: 0, sent: 1, skipped: false })
    expect(h.logger.warn).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'events.email-timestamp-failed', eventID: ev2.id }),
    )
    h.payload.update = origUpdate

    // afterChange hook catches unexpected dispatchEventEmail errors (e.g. findGlobal throws)
    const origFindGlobal = h.payload.findGlobal
    h.payload.findGlobal = vi.fn(async () => {
      throw new Error('settings read error')
    }) as never
    await expect(
      h.payload.create({
        collection: 'events' as never,
        data: { audience: 'admins', message: 'Still saved', title: 'Resilient' } as never,
      }),
    ).resolves.toMatchObject({ title: 'Resilient' })
    await expect(
      emitEvent(h.payload, { audience: 'admins', message: 'Still emitted', title: 'Resilient 2' }),
    ).resolves.toMatchObject({ title: 'Resilient 2' })
    expect(h.logger.warn).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'events.email-dispatch-failed' }),
    )
    h.payload.findGlobal = origFindGlobal

    // readEventConfig combinations (disabled, partial, complete)
    h.setSettings({
      email: { enabled: true, host: 'smtp.example.test' },
      events: { retentionDays: 21 },
    })
    await expect(readEventConfig(h.payload)).resolves.toMatchObject({
      emailConfigured: false,
      emailEnabled: true,
      retentionDays: 21,
    })
    h.setSettings({
      controllerURL: 'https://ot.example.test',
      email: {
        enabled: true,
        fromAddress: 'alerts@ot.example.test',
        host: 'smtp.example.test',
      },
    })
    await expect(readEventConfig(h.payload)).resolves.toMatchObject({
      controllerURL: 'https://ot.example.test',
      emailConfigured: true,
      emailEnabled: true,
      retentionDays: 14,
    })

    // eligibleEventWhere for user with no role (no roleID, no readable sites)
    const noRoleUser = {
      id: 'user-no-role',
      collection: 'users',
      email: 'norole@example.test',
      role: null,
    }
    expect(await eligibleEventWhere(h.makeReq(noRoleUser))).toEqual({
      and: [
        { audience: { equals: 'all' } },
        { or: [{ site: { exists: false } }, { site: { equals: null } }] },
      ],
    })

    // Non-finite limit/page fall back to defaults cleanly
    const nanInbox = await listUnacknowledgedEvents(h.makeReq(opA1), {
      limit: Number.NaN,
      page: Number.POSITIVE_INFINITY,
    })
    expect(nanInbox).toMatchObject({ limit: 25, page: 1 })

    // assertHumanOrigin rejects malformed request URLs and handles non-loopback production requests
    await expect(
      assertHumanOrigin(
        h.makeReq(opA1, {
          headers: { origin: 'http://localhost:3000' },
          url: 'http://[::1',
        }),
      ),
    ).rejects.toMatchObject({ status: 403 })

    // dispatchEventEmail skips non-string/.invalid emails and handles paginated user lists
    h.store.users.push({
      id: 'user-bad-email',
      email: 'placeholder@otserver.invalid',
      role: 'role-admin',
    })
    h.store.users.push({
      id: 'user-missing-email',
      email: null,
      role: 'role-admin',
    })
    const emailResult = await dispatchEventEmail(h.payload, {
      ...(ev2 as EventDocument),
      audience: 'admins',
    })
    expect(emailResult).toEqual({ attempted: 1, failed: 0, sent: 1, skipped: false })
  })
})

const startSimpleMockSmtp = async () => {
  const received: Array<{ rcptTo: string[]; data: string }> = []
  const server = net.createServer((socket) => {
    let buffer = ''
    let inData = false
    let rcptTo: string[] = []
    let data = ''
    const write = (line: string) => {
      if (!socket.destroyed) socket.write(`${line}\r\n`)
    }
    write('220 localhost ESMTP')
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8')
      for (;;) {
        const idx = buffer.indexOf('\n')
        if (idx === -1) break
        const line = buffer.slice(0, idx).replace(/\r$/, '')
        buffer = buffer.slice(idx + 1)
        if (inData) {
          if (line === '.') {
            inData = false
            received.push({ rcptTo: [...rcptTo], data })
            rcptTo = []
            data = ''
            write('250 2.0.0 OK')
          } else {
            data += (data ? '\r\n' : '') + (line.startsWith('..') ? line.slice(1) : line)
          }
          continue
        }
        const upper = line.toUpperCase()
        if (upper.startsWith('EHLO ')) write('250 localhost')
        else if (upper.startsWith('MAIL FROM:')) write('250 OK')
        else if (upper.startsWith('RCPT TO:')) {
          const match = /<([^>]+)>/.exec(line)
          if (match) rcptTo.push(match[1])
          write('250 OK')
        } else if (upper === 'DATA') {
          inData = true
          write('354 Start mail input')
        } else if (upper === 'QUIT') {
          write('221 Bye')
          socket.end()
        } else {
          write('250 OK')
        }
      }
    })
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const address = server.address() as net.AddressInfo
  return {
    port: address.port,
    received,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  }
}

describe('live Payload events, acknowledgements, retention cleanup, and email integration', () => {
  let payload: Payload
  let previousSettings: Record<string, unknown>
  let siteAId = ''
  let siteAChildId = ''
  let siteBId = ''
  let roleOpsAId = ''
  let roleOpsBId = ''
  let adminUser: { id: string; email: string }
  let userA1: { id: string; email: string }
  let userA2: { id: string; email: string }
  let userB: { id: string; email: string }
  const createdEventIDs: string[] = []

  const endpoints = Array.isArray(Events.endpoints) ? Events.endpoints : []
  const inboxEndpoint = endpoints.find((ep) => ep.path === '/inbox')!
  const ackOneEndpoint = endpoints.find((ep) => ep.path === '/:id/acknowledge')!
  const ackAllEndpoint = endpoints.find((ep) => ep.path === '/acknowledge-all')!
  const testEmailEndpoint = endpoints.find((ep) => ep.path === '/test-email')!

  const makeLiveReq = async (
    userDoc: Record<string, unknown>,
    options: {
      body?: unknown
      headers?: Record<string, string>
      method?: string
      routeParams?: Record<string, string>
      url?: string
    } = {},
  ) => {
    const req = await createLocalReq(
      {
        req: {
          headers: new Headers(options.headers ?? {}),
          method: options.method ?? 'GET',
          routeParams: options.routeParams,
          url: options.url ?? 'http://localhost:3000/api/events/inbox',
        },
        user: { ...userDoc, collection: 'users' } as never,
      },
      payload,
    )
    if (options.body !== undefined) {
      const text = typeof options.body === 'string' ? options.body : JSON.stringify(options.body)
      req.text = async () => text
    }
    return req
  }

  beforeAll(async () => {
    payload = await getPayload({ config })
    previousSettings = (await payload.findGlobal({
      slug: 'application-settings',
      depth: 0,
      overrideAccess: true,
    })) as unknown as Record<string, unknown>

    const siteTypes = await payload.find({
      collection: 'site-types',
      depth: 0,
      limit: 1,
      where: { active: { equals: true } },
    })
    const siteTypeID = siteTypes.docs[0].id

    const siteA = await payload.create({
      collection: 'sites',
      data: { name: `Events Plant A ${randomUUID()}`, type: siteTypeID },
    })
    siteAId = siteA.id

    const siteAChild = await payload.create({
      collection: 'sites',
      data: { name: `Events Cell A1 ${randomUUID()}`, parent: siteAId, type: siteTypeID },
    })
    siteAChildId = siteAChild.id

    const siteB = await payload.create({
      collection: 'sites',
      data: { name: `Events Plant B ${randomUUID()}`, type: siteTypeID },
    })
    siteBId = siteB.id

    const adminRole = await ensureAdminRole(payload)
    const roleOpsA = await payload.create({
      collection: 'user-roles',
      data: {
        alertCategories: ['import', 'security'],
        emailAlerts: true,
        name: `Events Ops A ${randomUUID()}`,
        permissions: [{ access: 'read', site: siteAId }],
      },
    })
    roleOpsAId = roleOpsA.id

    const roleOpsB = await payload.create({
      collection: 'user-roles',
      data: {
        alertCategories: ['import'],
        emailAlerts: false,
        name: `Events Ops B ${randomUUID()}`,
        permissions: [{ access: 'read', site: siteBId }],
      },
    })
    roleOpsBId = roleOpsB.id

    const suffix = randomUUID()
    const createdAdmin = await payload.create({
      collection: 'users',
      data: {
        email: `events-admin-${suffix}@example.test`,
        name: 'Events Admin',
        password: randomUUID(),
        role: adminRole.id,
      },
    })
    adminUser = { id: createdAdmin.id, email: createdAdmin.email }

    const createdA1 = await payload.create({
      collection: 'users',
      data: {
        email: `events-a1-${suffix}@example.test`,
        name: 'Operator A1',
        password: randomUUID(),
        role: roleOpsAId,
      },
    })
    userA1 = { id: createdA1.id, email: createdA1.email }

    const createdA2 = await payload.create({
      collection: 'users',
      data: {
        email: `events-a2-${suffix}@example.test`,
        name: 'Operator A2',
        password: randomUUID(),
        role: roleOpsAId,
      },
    })
    userA2 = { id: createdA2.id, email: createdA2.email }

    const createdB = await payload.create({
      collection: 'users',
      data: {
        email: `events-b-${suffix}@example.test`,
        name: 'Operator B',
        password: randomUUID(),
        role: roleOpsBId,
      },
    })
    userB = { id: createdB.id, email: createdB.email }
  })

  afterAll(async () => {
    if (!payload) return
    await payload.updateGlobal({
      slug: 'application-settings',
      data: {
        events: (previousSettings.events as Record<string, unknown>) ?? { retentionDays: 14 },
        email: (previousSettings.email as Record<string, unknown>) ?? {
          enabled: false,
          fromName: 'OTserver',
          fromAddress: '',
          host: '',
          port: 587,
          secure: false,
          requireTLS: true,
          username: '',
          smtpPasswordCredential: null,
          smtpPasswordConfigured: false,
        },
      } as never,
      overrideAccess: true,
    })

    for (const id of createdEventIDs) {
      try {
        await payload.delete({ collection: 'events', id, overrideAccess: true })
      } catch {
        // Already deleted by cleanup tests.
      }
    }
    for (const id of [adminUser?.id, userA1?.id, userA2?.id, userB?.id].filter(Boolean)) {
      await payload.delete({ collection: 'users', id, overrideAccess: true })
    }
    for (const id of [roleOpsAId, roleOpsBId].filter(Boolean)) {
      await payload.delete({ collection: 'user-roles', id, overrideAccess: true })
    }
    for (const id of [siteAChildId, siteAId, siteBId].filter(Boolean)) {
      await payload.delete({ collection: 'sites', id, overrideAccess: true })
    }
  })

  it('enforces multi-user independent acks, role/site targeting, and REST endpoints on live Payload', async () => {
    const a1Doc = await payload.findByID({ collection: 'users', id: userA1.id, depth: 0 })
    const a2Doc = await payload.findByID({ collection: 'users', id: userA2.id, depth: 0 })
    const bDoc = await payload.findByID({ collection: 'users', id: userB.id, depth: 0 })
    const adminDoc = await payload.findByID({ collection: 'users', id: adminUser.id, depth: 0 })

    // Emit site-scoped event for siteAChild (inherits siteA read access for opsRoleA)
    const evSiteA = await emitEvent(payload, {
      audience: 'roles',
      category: 'import',
      eventKey: 'live.import.siteA',
      link: '/admin/collections/assets',
      message: 'Import finished on Cell A1.',
      sendEmail: false,
      severity: 'warning',
      site: siteAChildId,
      title: 'Cell A1 import warning',
    })
    createdEventIDs.push(evSiteA.id)

    const evSiteB = await emitEvent(payload, {
      audience: 'roles',
      category: 'import',
      eventKey: 'live.import.siteB',
      message: 'Import finished on Plant B.',
      sendEmail: false,
      severity: 'info',
      site: siteBId,
      title: 'Plant B import info',
    })
    createdEventIDs.push(evSiteB.id)

    const evAdminOnly = await emitEvent(payload, {
      audience: 'admins',
      category: 'system',
      eventKey: 'live.system.admin',
      message: 'Maintenance status notice.',
      sendEmail: false,
      severity: 'critical',
      title: 'Admin-only alert',
    })
    createdEventIDs.push(evAdminOnly.id)

    // User A1 sees evSiteA (via parent siteA permission), NOT evSiteB or evAdminOnly
    const inboxA1Res = await inboxEndpoint.handler(
      await makeLiveReq(a1Doc as unknown as Record<string, unknown>, {
        url: 'http://localhost:3000/api/events/inbox?limit=25',
      }),
    )
    expect(inboxA1Res.status).toBe(200)
    expect(inboxA1Res.headers.get('cache-control')).toBe('private, no-store')
    const inboxA1 = (await inboxA1Res.json()) as {
      events: Array<{ id: string }>
      unreadCount: number
    }
    const a1IDs = inboxA1.events.map((e) => e.id)
    expect(a1IDs).toContain(evSiteA.id)
    expect(a1IDs).not.toContain(evSiteB.id)
    expect(a1IDs).not.toContain(evAdminOnly.id)

    // User A2 also sees evSiteA
    const inboxA2Before = (await (
      await inboxEndpoint.handler(await makeLiveReq(a2Doc as unknown as Record<string, unknown>))
    ).json()) as { events: Array<{ id: string }> }
    expect(inboxA2Before.events.map((e) => e.id)).toContain(evSiteA.id)

    // User B sees evSiteB, NOT evSiteA, and gets 404 attempting to ack evSiteA
    const inboxB = (await (
      await inboxEndpoint.handler(await makeLiveReq(bDoc as unknown as Record<string, unknown>))
    ).json()) as { events: Array<{ id: string }> }
    expect(inboxB.events.map((e) => e.id)).toContain(evSiteB.id)
    expect(inboxB.events.map((e) => e.id)).not.toContain(evSiteA.id)

    await expect(
      ackOneEndpoint.handler(
        await makeLiveReq(bDoc as unknown as Record<string, unknown>, {
          headers: { origin: 'http://localhost:3000' },
          method: 'POST',
          routeParams: { id: evSiteA.id },
          url: `http://localhost:3000/api/events/${evSiteA.id}/acknowledge`,
        }),
      ),
    ).rejects.toMatchObject({ status: 404 })

    // User A1 acknowledges evSiteA -> disappears for A1, stays unacknowledged for A2
    const ackA1Res = await ackOneEndpoint.handler(
      await makeLiveReq(a1Doc as unknown as Record<string, unknown>, {
        headers: { origin: 'http://localhost:3000' },
        method: 'POST',
        routeParams: { id: evSiteA.id },
        url: `http://localhost:3000/api/events/${evSiteA.id}/acknowledge`,
      }),
    )
    expect(ackA1Res.status).toBe(200)
    expect(await ackA1Res.json()).toMatchObject({ acknowledged: true, id: evSiteA.id })

    // Idempotent second ack by A1 succeeds without creating duplicate ack docs
    const ackA1Again = await ackOneEndpoint.handler(
      await makeLiveReq(a1Doc as unknown as Record<string, unknown>, {
        headers: { origin: 'http://localhost:3000' },
        method: 'POST',
        routeParams: { id: evSiteA.id },
        url: `http://localhost:3000/api/events/${evSiteA.id}/acknowledge`,
      }),
    )
    expect(ackA1Again.status).toBe(200)

    const inboxA1After = (await (
      await inboxEndpoint.handler(await makeLiveReq(a1Doc as unknown as Record<string, unknown>))
    ).json()) as { events: Array<{ id: string }> }
    expect(inboxA1After.events.map((e) => e.id)).not.toContain(evSiteA.id)

    const inboxA2StillUnread = (await (
      await inboxEndpoint.handler(await makeLiveReq(a2Doc as unknown as Record<string, unknown>))
    ).json()) as { events: Array<{ id: string }> }
    expect(inboxA2StillUnread.events.map((e) => e.id)).toContain(evSiteA.id)

    // Non-admin read of event-acknowledgements returns only own records
    const a1Acks = await payload.find({
      collection: 'event-acknowledgements',
      overrideAccess: false,
      user: a1Doc,
    })
    expect(a1Acks.docs.map((doc) => doc.event)).toContain(evSiteA.id)
    const a2Acks = await payload.find({
      collection: 'event-acknowledgements',
      overrideAccess: false,
      user: a2Doc,
    })
    expect(a2Acks.docs.map((doc) => doc.event)).not.toContain(evSiteA.id)

    // User A2 uses acknowledge-all with before timestamp
    const ackAllRes = await ackAllEndpoint.handler(
      await makeLiveReq(a2Doc as unknown as Record<string, unknown>, {
        body: { before: new Date(Date.now() + 1000).toISOString() },
        headers: { origin: 'http://localhost:3000' },
        method: 'POST',
        url: 'http://localhost:3000/api/events/acknowledge-all',
      }),
    )
    expect(ackAllRes.status).toBe(200)
    const ackAllBody = (await ackAllRes.json()) as {
      acknowledgedCount: number
      unreadCount: number
    }
    expect(ackAllBody.acknowledgedCount).toBeGreaterThanOrEqual(1)

    // Admin sees evAdminOnly in inbox and can read all events through Payload access
    const inboxAdmin = (await (
      await inboxEndpoint.handler(await makeLiveReq(adminDoc as unknown as Record<string, unknown>))
    ).json()) as { events: Array<{ id: string }> }
    expect(inboxAdmin.events.map((e) => e.id)).toContain(evAdminOnly.id)

    const adminEvents = await payload.find({
      collection: 'events',
      overrideAccess: false,
      user: adminDoc,
      where: { id: { in: [evSiteA.id, evSiteB.id, evAdminOnly.id] } },
    })
    expect(adminEvents.totalDocs).toBe(3)
  })

  it('cascades event-acknowledgements on delete and enforces configured retention cleanup', async () => {
    const a1Doc = await payload.findByID({ collection: 'users', id: userA1.id, depth: 0 })
    const a2Doc = await payload.findByID({ collection: 'users', id: userA2.id, depth: 0 })

    const expiredEvent = await emitEvent(payload, {
      audience: 'roles',
      category: 'security',
      message: 'Old security event to expire.',
      sendEmail: false,
      severity: 'info',
      site: siteAId,
      targetRoles: [roleOpsAId],
      title: 'Expired security event',
    })
    createdEventIDs.push(expiredEvent.id)

    const freshEvent = await emitEvent(payload, {
      audience: 'roles',
      category: 'security',
      message: 'Fresh security event to retain.',
      sendEmail: false,
      severity: 'info',
      site: siteAId,
      targetRoles: [roleOpsAId],
      title: 'Fresh security event',
    })
    createdEventIDs.push(freshEvent.id)

    await acknowledgeEvent(
      await makeLiveReq(a1Doc as unknown as Record<string, unknown>),
      expiredEvent.id,
    )
    await acknowledgeEvent(
      await makeLiveReq(a2Doc as unknown as Record<string, unknown>),
      expiredEvent.id,
    )
    await acknowledgeEvent(
      await makeLiveReq(a1Doc as unknown as Record<string, unknown>),
      freshEvent.id,
    )

    const acksBefore = await payload.find({
      collection: 'event-acknowledgements',
      overrideAccess: true,
      where: { event: { equals: expiredEvent.id } },
    })
    expect(acksBefore.totalDocs).toBe(2)

    // Configure 7-day retention and backdate expiredEvent to 10 days ago
    await payload.updateGlobal({
      slug: 'application-settings',
      data: { events: { retentionDays: 7 } },
      overrideAccess: true,
    })
    const tenDaysAgo = new Date(Date.now() - 10 * 86_400_000)
    const ObjectId = payload.db.connection.base.Types.ObjectId
    await payload.db.collections['events'].collection.updateOne(
      { _id: new ObjectId(expiredEvent.id) },
      { $set: { createdAt: tenDaysAgo } },
    )

    const summary = await cleanupExpiredEvents(payload)
    expect(summary.retentionDays).toBe(7)
    expect(summary.deletedEvents).toBeGreaterThanOrEqual(1)

    const expiredLookup = await payload.findByID({
      collection: 'events',
      id: expiredEvent.id,
      disableErrors: true,
      overrideAccess: true,
    })
    expect(expiredLookup).toBeNull()

    const acksAfter = await payload.find({
      collection: 'event-acknowledgements',
      overrideAccess: true,
      where: { event: { equals: expiredEvent.id } },
    })
    expect(acksAfter.totalDocs).toBe(0)

    // Fresh event and its acknowledgement survive cleanup
    const freshLookup = await payload.findByID({
      collection: 'events',
      id: freshEvent.id,
      disableErrors: true,
      overrideAccess: true,
    })
    expect(freshLookup?.id).toBe(freshEvent.id)
    const freshAcks = await payload.find({
      collection: 'event-acknowledgements',
      overrideAccess: true,
      where: { event: { equals: freshEvent.id } },
    })
    expect(freshAcks.totalDocs).toBe(1)
  })

  it('integrates with live payload.sendEmail (disabled by default vs enabled with mock SMTP) and /test-email', async () => {
    const adminDoc = await payload.findByID({ collection: 'users', id: adminUser.id, depth: 0 })
    const a1Doc = await payload.findByID({ collection: 'users', id: userA1.id, depth: 0 })

    // Ensure disabled first
    await payload.updateGlobal({
      slug: 'application-settings',
      data: { email: { enabled: false } },
      overrideAccess: true,
    })

    // payload.sendEmail safely no-ops when disabled
    const skipped = await payload.sendEmail({
      subject: 'Should be skipped',
      text: 'Email disabled',
      to: userA1.email,
    })
    expect(skipped).toEqual({ sent: false, skipped: true, reason: 'disabled' })

    // Non-admin rejected on /test-email; admin gets 400 when disabled
    await expect(
      testEmailEndpoint.handler(
        await makeLiveReq(a1Doc as unknown as Record<string, unknown>, {
          headers: { origin: 'http://localhost:3000' },
          method: 'POST',
          url: 'http://localhost:3000/api/events/test-email',
        }),
      ),
    ).rejects.toMatchObject({ status: 403 })

    const disabledTestRes = await testEmailEndpoint.handler(
      await makeLiveReq(adminDoc as unknown as Record<string, unknown>, {
        headers: { origin: 'http://localhost:3000' },
        method: 'POST',
        url: 'http://localhost:3000/api/events/test-email',
      }),
    )
    expect(disabledTestRes.status).toBe(400)
    expect(await disabledTestRes.json()).toMatchObject({ sent: false })

    // Start local mock SMTP server and enable email in ApplicationSettings
    const smtp = await startSimpleMockSmtp()
    try {
      await payload.updateGlobal({
        slug: 'application-settings',
        data: {
          email: {
            enabled: true,
            fromAddress: 'alerts@otserver.test',
            fromName: 'OTserver Live Test',
            host: '127.0.0.1',
            port: smtp.port,
            requireTLS: false,
            secure: false,
            username: '',
          },
        },
        overrideAccess: true,
      })

      // Emitting a site-scoped event sends email to opsRoleA (emailAlerts: true, siteA) and NOT opsRoleB (emailAlerts: false, siteB)
      const emailedEvent = await emitEvent(payload, {
        audience: 'roles',
        category: 'security',
        link: '/admin/collections/assets',
        message: 'Live SMTP alert body.',
        severity: 'warning',
        site: siteAChildId,
        targetRoles: [roleOpsAId, roleOpsBId],
        title: 'Live SMTP warning',
      })
      createdEventIDs.push(emailedEvent.id)

      const deliveredRecipients = smtp.received.flatMap((msg) => msg.rcptTo)
      expect(deliveredRecipients).toContain(userA1.email)
      expect(deliveredRecipients).toContain(userA2.email)
      expect(deliveredRecipients).not.toContain(userB.email)
      expect(smtp.received[0].data).toContain('Subject: [OTserver WARNING] Live SMTP warning')

      const persistedEvent = await payload.findByID({
        collection: 'events',
        id: emailedEvent.id,
        overrideAccess: true,
      })
      expect(persistedEvent.emailDispatchedAt).toBeTruthy()

      // Admin POST /api/events/test-email delivers via live payload.sendEmail and audits it
      const testRes = await testEmailEndpoint.handler(
        await makeLiveReq(adminDoc as unknown as Record<string, unknown>, {
          headers: { origin: 'http://localhost:3000' },
          method: 'POST',
          url: 'http://localhost:3000/api/events/test-email',
        }),
      )
      expect(testRes.status).toBe(200)
      expect(await testRes.json()).toEqual({ sent: true, to: adminUser.email })
      expect(smtp.received.flatMap((msg) => msg.rcptTo)).toContain(adminUser.email)

      const auditEntries = await payload.find({
        collection: 'audit-logs',
        limit: 5,
        overrideAccess: true,
        sort: '-createdAt',
        where: {
          and: [{ targetCollection: { equals: 'events' } }, { action: { equals: 'custom' } }],
        },
      })
      expect(
        auditEntries.docs.some((entry) => JSON.stringify(entry.changes).includes('test-email')),
      ).toBe(true)
    } finally {
      await smtp.close()
    }
  })
})
