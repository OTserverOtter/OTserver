import {
  APIError,
  type Access,
  type CollectionAfterChangeHook,
  type CollectionBeforeChangeHook,
  type CollectionBeforeDeleteHook,
  type CollectionConfig,
  type PayloadHandler,
} from 'payload'

import { adminOnly, hideFromNonAdmins } from '../access/authorization'
import {
  acknowledgeAllEvents,
  acknowledgeEvent,
  assertHumanOrigin,
  deleteEventAcknowledgements,
  dispatchEventEmail,
  eligibleEventWhere,
  listUnacknowledgedEvents,
  normalizeEventData,
  sendTestEmail,
  type EventDocument,
} from '../application/events'
import {
  EVENT_AUDIENCE_OPTIONS,
  EVENT_CATEGORY_OPTIONS,
  EVENT_SEVERITY_OPTIONS,
  validateEventLink,
} from '../domain/events'
import { safeFailure } from '../jobs/errors'

const NO_STORE_HEADERS = { 'Cache-Control': 'private, no-store' }

const canReadEvents: Access = ({ req }) => eligibleEventWhere(req, { forBell: false })

const normalizeAndValidateEvent: CollectionBeforeChangeHook = async ({
  data,
  operation,
  originalDoc,
  req,
}) => {
  if (operation === 'update' && req.context?.eventEmailTimestampUpdate) return data
  const merged = operation === 'update' ? { ...originalDoc, ...data } : data
  const normalized = await normalizeEventData(req.payload, merged, req)
  return { ...data, ...normalized }
}

const dispatchEmailOnCreate: CollectionAfterChangeHook = async ({ doc, operation, req }) => {
  if (operation !== 'create' || req.context?.skipEventEmailHook) return doc
  try {
    await dispatchEventEmail(req.payload, doc as unknown as EventDocument, req)
  } catch (error) {
    req.payload.logger.warn({
      event: 'events.email-dispatch-failed',
      eventID: String(doc.id),
      error: safeFailure(error),
    })
  }
  return doc
}

const cascadeDeleteAcknowledgements: CollectionBeforeDeleteHook = async ({ id, req }) => {
  await deleteEventAcknowledgements(req.payload, String(id), req)
}

const parsePositiveInt = (value: string | null): number | undefined => {
  if (!value) return undefined
  const parsed = Number(value)
  return Number.isInteger(parsed) && parsed > 0 ? parsed : undefined
}

const inboxHandler: PayloadHandler = async (req) => {
  const url = req.url ? new URL(req.url, 'http://otserver.invalid') : undefined
  const limit = parsePositiveInt(url?.searchParams.get('limit') ?? null)
  const page = parsePositiveInt(url?.searchParams.get('page') ?? null)
  const result = await listUnacknowledgedEvents(req, { limit, page })
  return Response.json(result, { headers: NO_STORE_HEADERS })
}

const acknowledgeOneHandler: PayloadHandler = async (req) => {
  await assertHumanOrigin(req)
  const id = req.routeParams?.id
  if ((typeof id !== 'string' && typeof id !== 'number') || !String(id).trim())
    throw new APIError('Select an event to acknowledge.', 400)
  const result = await acknowledgeEvent(req, String(id))
  return Response.json(result, { headers: NO_STORE_HEADERS })
}

const acknowledgeAllHandler: PayloadHandler = async (req) => {
  await assertHumanOrigin(req)
  let before: string | undefined
  if (req.text) {
    const raw = (await req.text()).trim()
    if (raw) {
      let parsed: unknown
      try {
        parsed = JSON.parse(raw)
      } catch {
        throw new APIError('Request body must be valid JSON.', 400)
      }
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
        throw new APIError('Request body must be a JSON object.', 400)
      const value = (parsed as Record<string, unknown>).before
      if (value !== undefined) {
        if (typeof value !== 'string') throw new APIError('Enter a valid before timestamp.', 400)
        before = value
      }
    }
  }
  const result = await acknowledgeAllEvents(req, { before })
  return Response.json(result, { headers: NO_STORE_HEADERS })
}

const testEmailHandler: PayloadHandler = async (req) => {
  await assertHumanOrigin(req)
  const result = await sendTestEmail(req)
  return Response.json(result.body, { headers: NO_STORE_HEADERS, status: result.status })
}

export const Events: CollectionConfig = {
  slug: 'events',
  labels: { singular: 'Event', plural: 'Events' },
  access: {
    create: adminOnly,
    delete: () => false,
    read: canReadEvents,
    update: () => false,
  },
  admin: {
    defaultColumns: ['createdAt', 'severity', 'category', 'title', 'audience', 'site'],
    description:
      'In-application notifications targeted by role and optional site scope. Expired events are cleaned up automatically.',
    group: 'Operations',
    hidden: hideFromNonAdmins,
    listSearchableFields: ['title', 'message', 'eventKey', 'category'],
    useAsTitle: 'title',
  },
  defaultSort: '-createdAt',
  disableBulkDelete: true,
  disableBulkEdit: true,
  endpoints: [
    {
      path: '/inbox',
      method: 'get',
      handler: inboxHandler,
      custom: {
        openapi: {
          summary: 'List unacknowledged events for the signed-in user',
          description:
            'Returns unacknowledged in-application events eligible for the signed-in human user based on role targeting and site read permissions.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': {
              description:
                '{unreadCount,totalDocs,page,limit,totalPages,hasNextPage,events:[{id,eventKey,category,severity,title,message,link,createdAt}]}',
            },
            '401': { description: 'Authentication required' },
            '403': { description: 'Human user principal required' },
          },
        },
      },
    },
    {
      path: '/acknowledge-all',
      method: 'post',
      handler: acknowledgeAllHandler,
      custom: {
        openapi: {
          summary: 'Acknowledge all unacknowledged events for the signed-in user',
          description:
            'Marks all currently eligible unacknowledged events (optionally up to an ISO timestamp in {before}) as acknowledged for the signed-in user only.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': { description: '{acknowledgedCount,unreadCount}' },
            '400': { description: 'Invalid request body or timestamp' },
            '401': { description: 'Authentication required' },
            '403': { description: 'Same-origin browser request and human user required' },
          },
        },
      },
    },
    {
      path: '/test-email',
      method: 'post',
      handler: testEmailHandler,
      custom: {
        openapi: {
          summary: 'Send a test email to the signed-in administrator',
          description:
            'Administrator-only. Sends a test message through the configured Payload email adapter to the signed-in administrator email address.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': { description: '{sent:true,to}' },
            '400': { description: 'Email delivery disabled or not configured' },
            '403': { description: 'Administrator access and same-origin request required' },
            '502': { description: 'SMTP delivery failed' },
          },
        },
      },
    },
    {
      path: '/:id/acknowledge',
      method: 'post',
      handler: acknowledgeOneHandler,
      custom: {
        openapi: {
          summary: 'Acknowledge one event for the signed-in user',
          description:
            'Idempotently acknowledges an eligible event for the signed-in user without affecting other users.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': { description: '{acknowledged:true,id,unreadCount}' },
            '401': { description: 'Authentication required' },
            '403': { description: 'Same-origin browser request and human user required' },
            '404': { description: 'Event not found or not accessible' },
          },
        },
      },
    },
  ],
  fields: [
    {
      name: 'eventKey',
      label: 'Event key',
      type: 'text',
      index: true,
      maxLength: 120,
    },
    {
      name: 'category',
      type: 'select',
      required: true,
      index: true,
      defaultValue: 'system',
      options: [...EVENT_CATEGORY_OPTIONS],
    },
    {
      name: 'severity',
      type: 'select',
      required: true,
      index: true,
      defaultValue: 'info',
      options: [...EVENT_SEVERITY_OPTIONS],
    },
    {
      name: 'title',
      type: 'text',
      required: true,
      maxLength: 200,
    },
    {
      name: 'message',
      type: 'textarea',
      required: true,
      maxLength: 4000,
    },
    {
      name: 'link',
      type: 'text',
      maxLength: 1024,
      validate: validateEventLink,
      admin: {
        description: 'Optional relative path inside OTserver starting with /.',
      },
    },
    {
      name: 'audience',
      type: 'select',
      required: true,
      index: true,
      defaultValue: 'roles',
      options: [...EVENT_AUDIENCE_OPTIONS],
    },
    {
      name: 'targetRoles',
      label: 'Target roles',
      type: 'relationship',
      relationTo: 'user-roles',
      hasMany: true,
      index: true,
      admin: {
        condition: (data) => (data?.audience ?? 'roles') === 'roles',
        description:
          'Leave empty when emitting programmatically to target roles subscribed to the event category.',
      },
    },
    {
      name: 'site',
      type: 'relationship',
      relationTo: 'sites',
      index: true,
      maxDepth: 0,
      admin: {
        description:
          'Optional site scope. Non-administrator users must also have read access to this site.',
      },
    },
    {
      name: 'sourceCollection',
      label: 'Source collection',
      type: 'text',
      maxLength: 100,
    },
    {
      name: 'sourceDocumentID',
      label: 'Source document ID',
      type: 'text',
      maxLength: 100,
    },
    {
      name: 'metadata',
      type: 'json',
    },
    {
      name: 'emailDispatchedAt',
      label: 'Email dispatched at',
      type: 'date',
      access: { create: () => false, update: () => false },
      admin: { readOnly: true, position: 'sidebar' },
    },
  ],
  hooks: {
    beforeChange: [normalizeAndValidateEvent],
    afterChange: [dispatchEmailOnCreate],
    beforeDelete: [cascadeDeleteAcknowledgements],
  },
  indexes: [{ fields: ['audience', 'createdAt'] }, { fields: ['site', 'createdAt'] }],
  lockDocuments: false,
}
