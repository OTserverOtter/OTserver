import {
  APIError,
  type CollectionSlug,
  type Payload,
  type PayloadRequest,
  type Where,
} from 'payload'

import { getAuthorization, relationshipID } from '../access/authorization'
import { writeAudit } from '../collections/AuditLogs'
import {
  buildAckKey,
  EVENT_AUDIENCES,
  EVENT_CATEGORIES,
  EVENT_SEVERITIES,
  formatEventEmail,
  validateEventLink,
  type EventAudience,
  type EventCategory,
  type EventSeverity,
} from '../domain/events'
import { withRequestContext } from '../integrations/payload/context'
import { systemRequest } from '../integrations/payload/requests'
import { inTransaction } from '../integrations/payload/transactions'
import { safeFailure } from '../jobs/errors'
import {
  configuredControllerURL,
  isLoopbackControllerURL,
  readEmailSettings,
  readEventRetentionDays,
} from './settings'

export const EVENTS_COLLECTION = 'events' as CollectionSlug
export const EVENT_ACKS_COLLECTION = 'event-acknowledgements' as CollectionSlug
export const EVENT_CLEANUP_TASK = 'event-cleanup-v1' as const
export const EVENT_CLEANUP_INTERVAL_MS = 86_400_000

const PAGE_SIZE = 100
const DEFAULT_INBOX_LIMIT = 25
const MAX_INBOX_LIMIT = 50

export type EventDocument = {
  audience: EventAudience
  category: EventCategory
  createdAt: string
  emailDispatchedAt?: string | null
  eventKey?: string | null
  id: string
  link?: string | null
  message: string
  metadata?: unknown
  severity: EventSeverity
  site?: string | { id: string } | null
  sourceCollection?: string | null
  sourceDocumentID?: string | null
  targetRoles?: Array<string | { id: string }> | null
  title: string
}

export type InboxEvent = {
  category: EventCategory
  createdAt: string
  eventKey: string | null
  id: string
  link: string | null
  message: string
  severity: EventSeverity
  title: string
}

export type EmitEventInput = {
  audience?: EventAudience
  category?: EventCategory
  eventKey?: string
  link?: string
  message: string
  metadata?: Record<string, unknown>
  sendEmail?: boolean
  severity?: EventSeverity
  site?: string | null
  sourceCollection?: string
  sourceDocumentID?: string
  targetRoles?: string[]
  title: string
}

type RoleAlertRecord = {
  alertCategories?: string[] | null
  emailAlerts?: boolean | null
  id: string
  isAdmin?: boolean | null
  permissions?: Array<{ access?: string; site?: unknown }> | null
}

const isDuplicateKeyError = (error: unknown): boolean => {
  const err = error as { code?: number; cause?: { code?: number }; message?: string }
  return (
    err?.code === 11000 ||
    err?.cause?.code === 11000 ||
    (typeof err?.message === 'string' && err.message.includes('E11000'))
  )
}

export const readEventConfig = async (payload: Payload, req?: PayloadRequest) => {
  const retentionDays = await readEventRetentionDays(payload, req)
  const email = await readEmailSettings(payload, req)
  const controllerURL = await configuredControllerURL(payload, req)

  return {
    controllerURL,
    emailConfigured: Boolean(email.enabled && email.host && email.fromAddress),
    emailEnabled: email.enabled,
    retentionDays,
  }
}

export const assertHumanOrigin = async (req: PayloadRequest) => {
  const origin = req.headers.get('origin')
  if (!origin || !req.url) throw new APIError('A same-origin browser request is required.', 403)

  const configured = await configuredControllerURL(req.payload, req)
  const allowedURLs: URL[] = []
  let hasConfiguredOrigin = false
  if (configured) {
    try {
      allowedURLs.push(new URL(configured))
      hasConfiguredOrigin = true
    } catch {
      // Ignore malformed public URL and fall back to request origin checks.
    }
  }

  const allowRequestOrigin = !hasConfiguredOrigin || process.env.NODE_ENV !== 'production'
  let requestURL: URL
  try {
    requestURL = new URL(req.url, 'http://otserver.invalid')
  } catch {
    throw new APIError('A same-origin browser request is required.', 403)
  }
  if (allowRequestOrigin || isLoopbackControllerURL(requestURL)) allowedURLs.push(requestURL)

  const firstHeader = (name: string) => req.headers.get(name)?.split(',')[0]?.trim()
  const host = firstHeader('x-forwarded-host') || req.headers.get('host')
  const protocol = firstHeader('x-forwarded-proto') || requestURL.protocol.slice(0, -1)
  if (host && ['http', 'https'].includes(protocol)) {
    try {
      const forwardedURL = new URL(`${protocol}://${host}`)
      if (allowRequestOrigin || isLoopbackControllerURL(forwardedURL))
        allowedURLs.push(forwardedURL)
    } catch {
      // Ignore malformed proxy headers and fail closed below.
    }
  }

  try {
    const browserURL = new URL(origin)
    if (
      allowedURLs.some(
        (url) =>
          url.origin === browserURL.origin ||
          (isLoopbackControllerURL(url) &&
            isLoopbackControllerURL(browserURL) &&
            url.protocol === browserURL.protocol &&
            url.port === browserURL.port),
      )
    )
      return
  } catch {
    // Reject invalid Origin values with the same error as cross-origin requests.
  }
  throw new APIError('Cross-origin event requests are not allowed.', 403)
}

export const requireHumanUser = async (req: PayloadRequest) => {
  if (
    typeof req.context?.otterScannerID === 'string' ||
    req.user?.collection === 'payload-mcp-api-keys'
  )
    throw new APIError('User authentication is required.', 403)
  if (!req.user) throw new APIError('Authentication is required.', 401)
  if (req.user.collection !== 'users') throw new APIError('User authentication is required.', 403)
  const auth = await getAuthorization(req)
  return {
    auth,
    email: typeof req.user.email === 'string' ? req.user.email.trim() : '',
    userID: String(req.user.id),
  }
}

export const eligibleEventWhere = async (
  req: PayloadRequest,
  options: { forBell?: boolean } = {},
): Promise<Where | boolean> => {
  if (
    !req.user ||
    req.user.collection !== 'users' ||
    typeof req.context?.otterScannerID === 'string'
  )
    return false

  const auth = await getAuthorization(req)
  const forBell = options.forBell ?? false

  if (auth.isAdmin) {
    if (!forBell) return true
    const clauses: Where[] = [{ audience: { in: ['all', 'admins'] } }]
    if (auth.roleID) {
      clauses.push({
        and: [{ audience: { equals: 'roles' } }, { targetRoles: { in: [auth.roleID] } }],
      })
    }
    return clauses.length === 1 ? clauses[0] : { or: clauses }
  }

  const audienceClauses: Where[] = [{ audience: { equals: 'all' } }]
  if (auth.roleID) {
    audienceClauses.push({
      and: [{ audience: { equals: 'roles' } }, { targetRoles: { in: [auth.roleID] } }],
    })
  }
  const audienceWhere: Where =
    audienceClauses.length === 1 ? audienceClauses[0] : { or: audienceClauses }

  const siteClauses: Where[] = [{ site: { exists: false } }, { site: { equals: null } }]
  if (auth.readableSiteIDs.length) siteClauses.push({ site: { in: auth.readableSiteIDs } })
  const siteWhere: Where = { or: siteClauses }

  return { and: [audienceWhere, siteWhere] }
}

export const resolveSubscribedRoleIDs = async (
  payload: Payload,
  category: EventCategory,
  req?: PayloadRequest,
): Promise<string[]> => {
  const roles = await payload.find({
    collection: 'user-roles',
    depth: 0,
    overrideAccess: true,
    pagination: false,
    ...(req ? { req } : {}),
    where: {
      or: [{ isAdmin: { equals: true } }, { alertCategories: { in: [category] } }],
    },
  })
  return [...new Set(roles.docs.map((role) => String(role.id)))]
}

const siteAncestors = async (
  payload: Payload,
  siteID: string,
  req?: PayloadRequest,
): Promise<Set<string>> => {
  const ancestors = new Set<string>()
  let current: string | undefined = siteID
  while (current && !ancestors.has(current)) {
    const node = await payload.findByID({
      collection: 'sites',
      id: current,
      depth: 0,
      disableErrors: true,
      overrideAccess: true,
      select: { parent: true },
      ...(req ? { req } : {}),
    })
    if (!node) break
    ancestors.add(current)
    const parent = relationshipID(node.parent)
    current = parent ? String(parent) : undefined
  }
  return ancestors
}

export const dispatchEventEmail = async (
  payload: Payload,
  event: EventDocument,
  req?: PayloadRequest,
): Promise<{ attempted: number; failed: number; sent: number; skipped: boolean }> => {
  const emailSettings = await readEmailSettings(payload, req)
  if (!emailSettings.enabled) return { attempted: 0, failed: 0, sent: 0, skipped: true }

  const targetRoleIDs = (event.targetRoles ?? [])
    .map((role) => relationshipID(role))
    .filter((id): id is string | number => id !== undefined)
    .map(String)

  let roleWhere: Where | undefined
  if (event.audience === 'admins') roleWhere = { isAdmin: { equals: true } }
  else if (event.audience === 'roles') {
    if (!targetRoleIDs.length) return { attempted: 0, failed: 0, sent: 0, skipped: false }
    roleWhere = { id: { in: targetRoleIDs } }
  }

  const rolesResult = await payload.find({
    collection: 'user-roles',
    depth: 0,
    overrideAccess: true,
    pagination: false,
    ...(req ? { req } : {}),
    ...(roleWhere ? { where: roleWhere } : {}),
  })
  const roles = rolesResult.docs as unknown as RoleAlertRecord[]

  const siteID = relationshipID(event.site)
  const ancestors = siteID ? await siteAncestors(payload, String(siteID), req) : undefined
  if (siteID && !ancestors?.size) return { attempted: 0, failed: 0, sent: 0, skipped: false }

  const eligibleRoleIDs = roles
    .filter((role) => {
      if (role.emailAlerts === false) return false
      if (!ancestors) return true
      if (role.isAdmin) return true
      return Boolean(
        role.permissions?.some((permission) => {
          const permSite = relationshipID(permission.site)
          return permSite !== undefined && ancestors.has(String(permSite))
        }),
      )
    })
    .map((role) => String(role.id))

  if (!eligibleRoleIDs.length) return { attempted: 0, failed: 0, sent: 0, skipped: false }

  const recipients = new Set<string>()
  let page = 1
  for (;;) {
    const usersResult = await payload.find({
      collection: 'users',
      depth: 0,
      limit: PAGE_SIZE,
      overrideAccess: true,
      page,
      select: { email: true },
      ...(req ? { req } : {}),
      where: { role: { in: eligibleRoleIDs } },
    })
    for (const user of usersResult.docs) {
      const email = typeof user.email === 'string' ? user.email.trim() : ''
      if (email && !email.endsWith('.invalid')) recipients.add(email)
    }
    if (!usersResult.hasNextPage) break
    page++
  }

  if (!recipients.size) return { attempted: 0, failed: 0, sent: 0, skipped: false }

  const controllerURL = await configuredControllerURL(payload, req)
  const formatted = formatEventEmail(event, controllerURL)
  let sent = 0
  let failed = 0
  for (const to of recipients) {
    try {
      const result = (await payload.sendEmail({
        html: formatted.html,
        subject: formatted.subject,
        text: formatted.text,
        to,
      })) as { skipped?: boolean } | undefined
      if (result?.skipped) continue
      sent++
    } catch (error) {
      failed++
      payload.logger.warn({
        event: 'events.email-delivery-failed',
        eventID: event.id,
        error: safeFailure(error),
      })
    }
  }

  if (sent > 0) {
    try {
      await payload.update({
        collection: EVENTS_COLLECTION,
        context: { eventEmailTimestampUpdate: true, skipEventEmailHook: true },
        data: { emailDispatchedAt: new Date().toISOString() } as never,
        id: event.id,
        overrideAccess: true,
        ...(req ? { req } : {}),
      })
    } catch (error) {
      payload.logger.warn({
        event: 'events.email-timestamp-failed',
        eventID: event.id,
        error: safeFailure(error),
      })
    }
  }

  return { attempted: recipients.size, failed, sent, skipped: false }
}

export const normalizeEventData = async (
  payload: Payload,
  data: Record<string, unknown>,
  req?: PayloadRequest,
) => {
  const title = typeof data.title === 'string' ? data.title.trim() : ''
  if (!title || title.length > 200)
    throw new APIError('Event title must be between 1 and 200 characters.', 400)

  const message = typeof data.message === 'string' ? data.message.trim() : ''
  if (!message || message.length > 4000)
    throw new APIError('Event message must be between 1 and 4,000 characters.', 400)

  const category = (data.category ?? 'system') as EventCategory
  if (!EVENT_CATEGORIES.includes(category))
    throw new APIError('Select a valid event category.', 400)

  const severity = (data.severity ?? 'info') as EventSeverity
  if (!EVENT_SEVERITIES.includes(severity))
    throw new APIError('Select a valid event severity.', 400)

  const audience = (data.audience ?? 'roles') as EventAudience
  if (!EVENT_AUDIENCES.includes(audience)) throw new APIError('Select a valid event audience.', 400)

  const linkCheck = validateEventLink(data.link)
  if (linkCheck !== true) throw new APIError(linkCheck, 400)

  const link = typeof data.link === 'string' ? data.link.trim() || null : null
  const eventKey = typeof data.eventKey === 'string' ? data.eventKey.trim() || null : null
  if (eventKey && eventKey.length > 120)
    throw new APIError('Event key must be at most 120 characters.', 400)

  let targetRoles: string[] = []
  if (audience === 'roles') {
    const raw: unknown[] = Array.isArray(data.targetRoles) ? data.targetRoles : []
    const explicit: string[] = [
      ...new Set(
        raw
          .map((item: unknown) => relationshipID(item))
          .filter((id): id is string | number => id !== undefined)
          .map((id) => String(id).trim())
          .filter(Boolean),
      ),
    ]
    targetRoles = explicit.length
      ? explicit
      : await resolveSubscribedRoleIDs(payload, category, req)
    if (!targetRoles.length)
      throw new APIError('Select at least one target role for a role-targeted event.', 400)
  }

  return {
    audience,
    category,
    eventKey,
    link,
    message,
    severity,
    targetRoles,
    title,
  }
}

export const emitEvent = async (
  payload: Payload,
  input: EmitEventInput,
  req?: PayloadRequest,
): Promise<EventDocument> => {
  const localReq = req ?? (await systemRequest(payload))
  const normalized = await normalizeEventData(
    payload,
    {
      audience: input.audience,
      category: input.category,
      eventKey: input.eventKey,
      link: input.link,
      message: input.message,
      severity: input.severity,
      targetRoles: input.targetRoles,
      title: input.title,
    },
    localReq,
  )

  const created = (await withRequestContext(localReq, { skipEventEmailHook: true }, () =>
    payload.create({
      collection: EVENTS_COLLECTION,
      data: {
        audience: normalized.audience,
        category: normalized.category,
        ...(normalized.eventKey ? { eventKey: normalized.eventKey } : {}),
        ...(normalized.link ? { link: normalized.link } : {}),
        message: normalized.message,
        ...(input.metadata !== undefined ? { metadata: input.metadata } : {}),
        severity: normalized.severity,
        ...(input.site ? { site: input.site } : {}),
        ...(input.sourceCollection ? { sourceCollection: input.sourceCollection } : {}),
        ...(input.sourceDocumentID ? { sourceDocumentID: input.sourceDocumentID } : {}),
        targetRoles: normalized.targetRoles,
        title: normalized.title,
      } as never,
      overrideAccess: true,
      req: localReq,
    }),
  )) as unknown as EventDocument

  if (input.sendEmail !== false) {
    try {
      await dispatchEventEmail(payload, created, req ? localReq : undefined)
    } catch (error) {
      payload.logger.warn({
        event: 'events.email-dispatch-failed',
        eventID: created.id,
        error: safeFailure(error),
      })
    }
  }

  return created
}

const loadAcknowledgedEventIDs = async (req: PayloadRequest, userID: string): Promise<string[]> => {
  const result = await req.payload.find({
    collection: EVENT_ACKS_COLLECTION,
    depth: 0,
    overrideAccess: true,
    pagination: false,
    req,
    select: { event: true } as never,
    where: { user: { equals: userID } },
  })
  const ids = new Set<string>()
  for (const doc of result.docs as unknown as Array<{ event?: unknown }>) {
    const id = relationshipID(doc.event)
    if (id !== undefined) ids.add(String(id))
  }
  return [...ids]
}

const unacknowledgedWhere = (
  eligibility: Where,
  acknowledgedIDs: string[],
  extra?: Where,
): Where => {
  const clauses: Where[] = [eligibility]
  if (acknowledgedIDs.length) clauses.push({ id: { not_in: acknowledgedIDs } })
  if (extra) clauses.push(extra)
  return clauses.length === 1 ? clauses[0] : { and: clauses }
}

const countUnacknowledgedEvents = async (req: PayloadRequest, userID: string): Promise<number> => {
  const eligibility = (await eligibleEventWhere(req, { forBell: true })) as Where
  const acknowledgedIDs = await loadAcknowledgedEventIDs(req, userID)
  const where = unacknowledgedWhere(eligibility, acknowledgedIDs)
  const counted = await req.payload.count({
    collection: EVENTS_COLLECTION,
    overrideAccess: true,
    req,
    where,
  })
  return counted.totalDocs
}

const toInboxEvent = (doc: EventDocument): InboxEvent => ({
  category: doc.category,
  createdAt: doc.createdAt,
  eventKey: doc.eventKey ?? null,
  id: String(doc.id),
  link: doc.link ?? null,
  message: doc.message,
  severity: doc.severity,
  title: doc.title,
})

export const listUnacknowledgedEvents = async (
  req: PayloadRequest,
  options: { limit?: number; page?: number } = {},
) => {
  const { userID } = await requireHumanUser(req)
  const rawLimit = options.limit ?? DEFAULT_INBOX_LIMIT
  const limit = Math.min(
    MAX_INBOX_LIMIT,
    Math.max(1, Number.isFinite(rawLimit) ? Math.trunc(rawLimit) : DEFAULT_INBOX_LIMIT),
  )
  const rawPage = options.page ?? 1
  const page = Math.max(1, Number.isFinite(rawPage) ? Math.trunc(rawPage) : 1)

  const eligibility = (await eligibleEventWhere(req, { forBell: true })) as Where
  const acknowledgedIDs = await loadAcknowledgedEventIDs(req, userID)
  const where = unacknowledgedWhere(eligibility, acknowledgedIDs)

  const result = await req.payload.find({
    collection: EVENTS_COLLECTION,
    depth: 0,
    limit,
    overrideAccess: true,
    page,
    req,
    sort: '-createdAt',
    where,
  })

  return {
    events: (result.docs as unknown as EventDocument[]).map(toInboxEvent),
    hasNextPage: result.hasNextPage,
    limit: result.limit,
    page: result.page ?? page,
    totalDocs: result.totalDocs,
    totalPages: result.totalPages,
    unreadCount: result.totalDocs,
  }
}

export const acknowledgeEvent = async (req: PayloadRequest, eventID: string) => {
  const { userID } = await requireHumanUser(req)
  const normalizedID = eventID.trim()
  if (!normalizedID) throw new APIError('Select an event to acknowledge.', 400)

  try {
    await inTransaction(req, async () => {
      const eligibility = await eligibleEventWhere(req, { forBell: false })
      if (eligibility === false) throw new APIError('Event not found.', 404)

      const where: Where =
        eligibility === true
          ? { id: { equals: normalizedID } }
          : { and: [{ id: { equals: normalizedID } }, eligibility] }

      const found = await req.payload.find({
        collection: EVENTS_COLLECTION,
        depth: 0,
        limit: 1,
        overrideAccess: true,
        pagination: false,
        req,
        select: { title: true } as never,
        where,
      })
      if (!found.docs.length) throw new APIError('Event not found.', 404)

      const key = buildAckKey(normalizedID, userID)
      const existing = await req.payload.find({
        collection: EVENT_ACKS_COLLECTION,
        depth: 0,
        limit: 1,
        overrideAccess: true,
        pagination: false,
        req,
        select: { ackKey: true } as never,
        where: { ackKey: { equals: key } },
      })
      if (existing.docs.length) return

      await req.payload.create({
        collection: EVENT_ACKS_COLLECTION,
        data: {
          ackKey: key,
          acknowledgedAt: new Date().toISOString(),
          event: normalizedID,
          user: userID,
        } as never,
        overrideAccess: true,
        req,
      })
    })
  } catch (error) {
    if (!isDuplicateKeyError(error)) throw error
  }

  const unreadCount = await countUnacknowledgedEvents(req, userID)
  return { acknowledged: true, id: normalizedID, unreadCount }
}

export const acknowledgeAllEvents = async (
  req: PayloadRequest,
  options: { before?: string } = {},
) => {
  const { userID } = await requireHumanUser(req)
  let beforeISO: string | undefined
  if (options.before !== undefined) {
    const parsed = Date.parse(options.before)
    if (!Number.isFinite(parsed)) throw new APIError('Enter a valid before timestamp.', 400)
    beforeISO = new Date(parsed).toISOString()
  }

  const eligibility = (await eligibleEventWhere(req, { forBell: true })) as Where
  const acknowledgedIDs = await loadAcknowledgedEventIDs(req, userID)
  let acknowledgedCount = 0
  let afterID: string | undefined

  for (;;) {
    const extraClauses: Where[] = []
    if (beforeISO) extraClauses.push({ createdAt: { less_than_equal: beforeISO } })
    if (afterID) extraClauses.push({ id: { greater_than: afterID } })
    const extra =
      extraClauses.length === 0
        ? undefined
        : extraClauses.length === 1
          ? extraClauses[0]
          : { and: extraClauses }
    const where = unacknowledgedWhere(eligibility, acknowledgedIDs, extra)

    const batch = await req.payload.find({
      collection: EVENTS_COLLECTION,
      depth: 0,
      limit: PAGE_SIZE,
      overrideAccess: true,
      pagination: false,
      req,
      select: { title: true } as never,
      sort: 'id',
      where,
    })
    if (!batch.docs.length) break

    const batchIDs = (batch.docs as unknown as Array<{ id: string | number }>).map((doc) =>
      String(doc.id),
    )
    for (const eventID of batchIDs) {
      const key = buildAckKey(eventID, userID)
      try {
        const created = await inTransaction(req, async () => {
          const existing = await req.payload.find({
            collection: EVENT_ACKS_COLLECTION,
            depth: 0,
            limit: 1,
            overrideAccess: true,
            pagination: false,
            req,
            select: { ackKey: true } as never,
            where: { ackKey: { equals: key } },
          })
          if (existing.docs.length) return false
          await req.payload.create({
            collection: EVENT_ACKS_COLLECTION,
            data: {
              ackKey: key,
              acknowledgedAt: new Date().toISOString(),
              event: eventID,
              user: userID,
            } as never,
            overrideAccess: true,
            req,
          })
          return true
        })
        if (created) acknowledgedCount++
      } catch (error) {
        if (!isDuplicateKeyError(error)) throw error
      }
    }

    if (batch.docs.length < PAGE_SIZE) break
    afterID = batchIDs.at(-1)
  }

  const unreadCount = await countUnacknowledgedEvents(req, userID)
  return { acknowledgedCount, unreadCount }
}

export const deleteEventAcknowledgements = async (
  payload: Payload,
  eventID: string,
  req: PayloadRequest,
) => {
  for (;;) {
    const batch = await payload.find({
      collection: EVENT_ACKS_COLLECTION,
      depth: 0,
      limit: PAGE_SIZE,
      overrideAccess: true,
      pagination: false,
      req,
      select: { ackKey: true } as never,
      sort: 'id',
      where: { event: { equals: eventID } },
    })
    if (!batch.docs.length) break
    for (const ack of batch.docs as unknown as Array<{ id: string | number }>) {
      await payload.delete({
        collection: EVENT_ACKS_COLLECTION,
        id: String(ack.id),
        overrideAccess: true,
        req,
      })
    }
  }
}

export const cleanupExpiredEvents = async (payload: Payload, req?: PayloadRequest) => {
  const localReq = req ?? (await systemRequest(payload))
  const retentionDays = await readEventRetentionDays(payload, localReq)
  const cutoff = new Date(Date.now() - retentionDays * 86_400_000).toISOString()
  let deletedEvents = 0

  for (;;) {
    const expired = await payload.find({
      collection: EVENTS_COLLECTION,
      depth: 0,
      limit: PAGE_SIZE,
      overrideAccess: true,
      pagination: false,
      req: localReq,
      select: { title: true } as never,
      sort: 'id',
      where: { createdAt: { less_than_equal: cutoff } },
    })
    if (!expired.docs.length) break
    for (const doc of expired.docs as unknown as Array<{ id: string | number }>) {
      await payload.delete({
        collection: EVENTS_COLLECTION,
        id: String(doc.id),
        overrideAccess: true,
        req: localReq,
      })
      deletedEvents++
    }
  }

  if (deletedEvents > 0) {
    payload.logger.info({
      event: 'events.cleaned',
      cutoff,
      deletedEvents,
      retentionDays,
    })
  }

  return { cutoff, deletedEvents, retentionDays }
}

export const scheduleEventCleanup = async (payload: Payload) => {
  const pending = await payload.find({
    collection: 'payload-jobs',
    limit: 1,
    pagination: false,
    sort: '-createdAt',
    where: {
      and: [{ taskSlug: { equals: EVENT_CLEANUP_TASK } }, { completedAt: { exists: false } }],
    },
  })
  if (pending.docs.length) return

  const completed = await payload.find({
    collection: 'payload-jobs',
    limit: 1,
    pagination: false,
    sort: '-createdAt',
    where: {
      and: [{ taskSlug: { equals: EVENT_CLEANUP_TASK } }, { completedAt: { exists: true } }],
    },
  })
  if (
    completed.docs[0] &&
    Date.parse(completed.docs[0].createdAt) > Date.now() - EVENT_CLEANUP_INTERVAL_MS
  )
    return

  await payload.jobs.queue({
    task: EVENT_CLEANUP_TASK as never,
    queue: 'maintenance',
    input: { version: 1 } as never,
    req: await systemRequest(payload),
  })
}

export const sendTestEmail = async (
  req: PayloadRequest,
): Promise<{ body: { error?: string; sent: boolean; to?: string }; status: number }> => {
  const { auth, email } = await requireHumanUser(req)
  if (!auth.isAdmin) throw new APIError('Administrator access required.', 403)
  if (!email) {
    return {
      status: 400,
      body: { sent: false, error: 'Your user account has no email address configured.' },
    }
  }

  const emailSettings = await readEmailSettings(req.payload, req)
  if (!emailSettings.enabled) {
    return {
      status: 400,
      body: { sent: false, error: 'Email delivery is disabled in Application settings.' },
    }
  }
  if (!emailSettings.host || !emailSettings.fromAddress) {
    return {
      status: 400,
      body: {
        sent: false,
        error:
          'Configure SMTP host and From address in Application settings before sending a test email.',
      },
    }
  }

  const controllerURL = await configuredControllerURL(req.payload, req)
  const formatted = formatEventEmail(
    {
      category: 'system',
      createdAt: new Date().toISOString(),
      message: 'This is a test email from OTserver confirming your SMTP configuration works.',
      severity: 'info',
      title: 'Test email',
    },
    controllerURL,
  )

  try {
    const result = (await req.payload.sendEmail({
      html: formatted.html,
      subject: formatted.subject,
      text: formatted.text,
      to: email,
    })) as { skipped?: boolean } | undefined
    if (result?.skipped) {
      return {
        status: 400,
        body: { sent: false, error: 'Email delivery is disabled in Application settings.' },
      }
    }
  } catch (error) {
    req.payload.logger.warn({
      event: 'events.test-email-failed',
      error: safeFailure(error),
    })
    return {
      status: 502,
      body: {
        sent: false,
        error: 'Failed to deliver the test email. Check your SMTP settings and server logs.',
      },
    }
  }

  await writeAudit({
    action: 'custom',
    after: { action: 'test-email', to: email },
    req,
    targetCollection: 'events',
  })

  return { status: 200, body: { sent: true, to: email } }
}
