import type { CollectionAfterChangeHook, Payload, PayloadRequest } from 'payload'

import { relationshipID } from '../access/authorization'
import {
  ASSET_NOTIFICATION_FIELDS,
  diffAssetFields,
  extractRelationshipID,
  formatChangedAssetEvent,
  formatNewAssetEvent,
  formatSiteDepartureEvent,
  groupRolesForFieldChanges,
  groupRolesForNewAsset,
  groupRolesForSiteDeparture,
  type AssetNotificationField,
  type RoleNotificationConfig,
} from '../domain/assetNotifications'
import { safeFailure } from '../jobs/errors'
import { dispatchEventEmail, emitEvent, type EventDocument } from './events'

export const ASSET_NOTIFICATION_SKIP_CONTEXT_FLAGS = [
  'skipAssetNotifications',
  'vulnerabilityCountSync',
  'networkProjection',
  'assetClassMigration',
  'assetClassReclassification',
  'assetTagReclassification',
  'assetTagRefresh',
  'identityMigration',
] as const

type StoredRoleDoc = {
  assetNotifications?: {
    notifyOnFieldChange?: boolean | null
    notifyOnNewAsset?: boolean | null
    watchedCustomFields?: unknown
    watchedFields?: unknown
  } | null
  id: string | number
  isAdmin?: boolean | null
  permissions?: Array<{ site?: unknown }> | null
}

const shouldSkipNotification = (
  context: Record<string, unknown>,
  reqContext: Record<string, unknown>,
): boolean =>
  ASSET_NOTIFICATION_SKIP_CONTEXT_FLAGS.some(
    (flag) => Boolean(context[flag]) || Boolean(reqContext[flag]),
  )

const toRoleConfig = (doc: StoredRoleDoc): RoleNotificationConfig => {
  const settings = doc.assetNotifications
  const watchedFields = Array.isArray(settings?.watchedFields)
    ? [
        ...new Set(
          settings.watchedFields.filter(
            (field): field is AssetNotificationField =>
              typeof field === 'string' && ASSET_NOTIFICATION_FIELDS.has(field),
          ),
        ),
      ]
    : []
  const watchedCustomFields = Array.isArray(settings?.watchedCustomFields)
    ? [
        ...new Set(
          settings.watchedCustomFields
            .map((item) => extractRelationshipID(item))
            .filter((id): id is string => id !== null),
        ),
      ]
    : []
  const siteIDs = [
    ...new Set(
      (doc.permissions ?? [])
        .map((permission) => extractRelationshipID(permission.site))
        .filter((id): id is string => id !== null),
    ),
  ]

  return {
    id: String(doc.id),
    isAdmin: doc.isAdmin === true,
    notifyOnFieldChange: settings?.notifyOnFieldChange === true,
    notifyOnNewAsset: settings?.notifyOnNewAsset === true,
    siteIDs,
    watchedCustomFields,
    watchedFields,
  }
}

const loadNotificationRoles = async (
  payload: Payload,
  req: PayloadRequest,
): Promise<RoleNotificationConfig[]> => {
  const reuse = req.context.importReuse === true
  const cached = req.context.assetNotificationRoles as RoleNotificationConfig[] | undefined
  if (reuse && cached) return cached

  const result = await payload.find({
    collection: 'user-roles',
    depth: 0,
    overrideAccess: true,
    pagination: false,
    req,
    select: {
      assetNotifications: true,
      isAdmin: true,
      permissions: true,
    },
    where: {
      or: [
        { 'assetNotifications.notifyOnNewAsset': { equals: true } },
        { 'assetNotifications.notifyOnFieldChange': { equals: true } },
      ],
    },
  })
  const roles = (result.docs as unknown as StoredRoleDoc[]).map(toRoleConfig)
  if (reuse) req.context.assetNotificationRoles = roles
  return roles
}

const loadSiteAncestors = async (
  payload: Payload,
  siteID: string,
  req: PayloadRequest,
): Promise<Set<string>> => {
  const reuse = req.context.importReuse === true
  let cache = req.context.assetNotificationSiteAncestors as Map<string, Set<string>> | undefined
  if (reuse && cache?.has(siteID)) return cache.get(siteID)!

  const ancestors = new Set<string>()
  let current: string | undefined = siteID
  while (current && !ancestors.has(current)) {
    const node = await payload.findByID({
      collection: 'sites',
      depth: 0,
      disableErrors: true,
      id: current,
      overrideAccess: true,
      req,
      select: { parent: true },
    })
    if (!node) break
    ancestors.add(current)
    const parent = relationshipID(node.parent)
    current = parent ? String(parent) : undefined
  }

  if (reuse) {
    if (!cache) {
      cache = new Map<string, Set<string>>()
      req.context.assetNotificationSiteAncestors = cache
    }
    cache.set(siteID, ancestors)
  }
  return ancestors
}

const loadCustomFieldLabels = async (
  payload: Payload,
  fieldIDs: string[],
  req: PayloadRequest,
): Promise<Map<string, string>> => {
  const reuse = req.context.importReuse === true
  const cached = req.context.assetNotificationCustomFieldLabels as Map<string, string> | undefined
  if (reuse && cached) return cached

  const result = await payload.find({
    collection: 'asset-fields',
    depth: 0,
    overrideAccess: true,
    pagination: false,
    req,
    select: { label: true },
    ...(reuse ? {} : { where: { id: { in: fieldIDs } } }),
  })
  const labels = new Map<string, string>()
  for (const field of result.docs as unknown as Array<{ id: string | number; label?: unknown }>) {
    if (typeof field.label === 'string' && field.label.trim()) {
      labels.set(String(field.id), field.label.trim())
    }
  }
  if (reuse) req.context.assetNotificationCustomFieldLabels = labels
  return labels
}

export const flushDeferredEventEmails = async (
  payload: Payload,
  events: EventDocument[],
  req?: PayloadRequest,
): Promise<void> => {
  for (const event of events) {
    try {
      await dispatchEventEmail(payload, event, req)
    } catch (error) {
      payload.logger.warn({
        event: 'asset-notifications.email-dispatch-failed',
        eventID: event.id,
        error: safeFailure(error),
      })
    }
  }
}

/** Flush emails strictly after commit by verifying each event exists outside the transaction. */
export const flushCommittedEventEmails = async (
  payload: Payload,
  events: EventDocument[],
): Promise<void> => {
  for (const event of events) {
    try {
      const committed = await payload.findByID({
        collection: 'events',
        depth: 0,
        disableErrors: true,
        id: event.id,
        overrideAccess: true,
        select: { title: true },
      })
      if (!committed) continue
      await dispatchEventEmail(payload, event)
    } catch (error) {
      payload.logger.warn({
        event: 'asset-notifications.email-dispatch-failed',
        eventID: event.id,
        error: safeFailure(error),
      })
    }
  }
}

const dispatchOrDeferEmails = async (
  payload: Payload,
  events: EventDocument[],
  req: PayloadRequest,
): Promise<void> => {
  if (!events.length) return
  if (Array.isArray(req.context.deferredEventEmails)) {
    ;(req.context.deferredEventEmails as EventDocument[]).push(...events)
    return
  }
  await flushDeferredEventEmails(payload, events, req)
}

export const notifyAssetChange: CollectionAfterChangeHook = async ({
  context,
  doc,
  operation,
  previousDoc,
  req,
}) => {
  if (shouldSkipNotification(context, req.context)) return doc

  const assetID = String(doc.id)
  try {
    const roles = await loadNotificationRoles(req.payload, req)
    if (!roles.length) return doc

    const emitted: EventDocument[] = []

    if (operation === 'create') {
      const siteID = extractRelationshipID(doc.site)
      if (!siteID) return doc
      const ancestors = await loadSiteAncestors(req.payload, siteID, req)
      if (!ancestors.size) return doc
      const targetRoles = groupRolesForNewAsset(roles, ancestors)
      if (!targetRoles.length) return doc

      const eventInput = formatNewAssetEvent({
        assetID,
        assetName: typeof doc.name === 'string' ? doc.name : null,
        assetSiteID: siteID,
        importSource: typeof doc.importSource === 'string' ? doc.importSource : null,
        targetRoles,
      })
      emitted.push(await emitEvent(req.payload, { ...eventInput, sendEmail: false }, req))
      await dispatchOrDeferEmails(req.payload, emitted, req)
      return doc
    }

    if (operation !== 'update') return doc
    const changeRoles = roles.filter((role) => role.notifyOnFieldChange)
    if (!changeRoles.length) return doc

    const diff = diffAssetFields(
      previousDoc as Record<string, unknown> | undefined,
      doc as Record<string, unknown>,
    )
    if (!diff.builtIn.length && !diff.custom.length) return doc

    let customFieldLabels = new Map<string, string>()
    if (diff.custom.length) {
      const watchedCustomIDs = new Set(changeRoles.flatMap((role) => role.watchedCustomFields))
      const relevantCustomIDs = diff.custom
        .map((item) => item.fieldID)
        .filter((id) => watchedCustomIDs.has(id))
      if (relevantCustomIDs.length) {
        customFieldLabels = await loadCustomFieldLabels(req.payload, relevantCustomIDs, req)
      }
      diff.custom = diff.custom.filter((item) => customFieldLabels.has(item.fieldID))
    }
    if (!diff.builtIn.length && !diff.custom.length) return doc

    const assetName = typeof doc.name === 'string' ? doc.name : null

    if (diff.siteChanged && diff.previousSiteID && diff.nextSiteID) {
      const [previousAncestors, nextAncestors] = await Promise.all([
        loadSiteAncestors(req.payload, diff.previousSiteID, req),
        loadSiteAncestors(req.payload, diff.nextSiteID, req),
      ])

      if (nextAncestors.size) {
        for (const group of groupRolesForFieldChanges(changeRoles, nextAncestors, diff)) {
          const eventInput = formatChangedAssetEvent({
            assetID,
            assetName,
            assetSiteID: diff.nextSiteID,
            builtIn: group.builtIn,
            custom: group.custom,
            customFieldLabels,
            targetRoles: group.roleIDs,
          })
          emitted.push(await emitEvent(req.payload, { ...eventInput, sendEmail: false }, req))
        }
      }

      if (previousAncestors.size) {
        const departingRoles = groupRolesForSiteDeparture(
          changeRoles,
          previousAncestors,
          nextAncestors,
        )
        if (departingRoles.length) {
          const departureInput = formatSiteDepartureEvent({
            assetID,
            assetName,
            previousSiteID: diff.previousSiteID,
            targetRoles: departingRoles,
          })
          emitted.push(await emitEvent(req.payload, { ...departureInput, sendEmail: false }, req))
        }
      }
    } else {
      const siteID = diff.nextSiteID
      if (!siteID) return doc
      const ancestors = await loadSiteAncestors(req.payload, siteID, req)
      if (!ancestors.size) return doc

      for (const group of groupRolesForFieldChanges(changeRoles, ancestors, diff)) {
        const eventInput = formatChangedAssetEvent({
          assetID,
          assetName,
          assetSiteID: siteID,
          builtIn: group.builtIn,
          custom: group.custom,
          customFieldLabels,
          targetRoles: group.roleIDs,
        })
        emitted.push(await emitEvent(req.payload, { ...eventInput, sendEmail: false }, req))
      }
    }

    await dispatchOrDeferEmails(req.payload, emitted, req)
  } catch (error) {
    req.payload.logger.warn({
      event: 'asset-notifications.failed',
      assetID,
      error: safeFailure(error),
    })
  }

  return doc
}
