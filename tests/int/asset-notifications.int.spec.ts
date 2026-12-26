import { randomUUID } from 'node:crypto'
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { createLocalReq, getPayload, type Payload, type PayloadRequest } from 'payload'

import config from '@/payload.config'
import {
  ASSET_NOTIFICATION_SKIP_CONTEXT_FLAGS,
  flushCommittedEventEmails,
  flushDeferredEventEmails,
  notifyAssetChange,
} from '../../src/application/assetNotifications'
import { Assets } from '../../src/collections/Assets'
import { listUnacknowledgedEvents } from '../../src/application/events'
import { processImport } from '../../src/application/processImport'
import { executeQueuedImport } from '../../src/application/queuedImports'
import { ensureAdminRole } from '../../src/collections/UserRoles'
import {
  ASSET_CHANGED_EVENT_KEY,
  ASSET_CREATED_EVENT_KEY,
  ASSET_NOTIFICATION_FIELD_OPTIONS,
  diffAssetFields,
  extractRelationshipID,
  formatChangedAssetEvent,
  formatNewAssetEvent,
  formatNotificationValue,
  formatSiteDepartureEvent,
  groupRolesForFieldChanges,
  groupRolesForNewAsset,
  groupRolesForSiteDeparture,
  MAX_EVENT_MESSAGE_LENGTH,
  MAX_EVENT_TITLE_LENGTH,
  MAX_VALUE_LENGTH,
  truncateText,
  validateAssetNotificationSettings,
  type RoleNotificationConfig,
} from '../../src/domain/assetNotifications'
import { migrateIdentity, performIdentityAction } from '../../src/identity/actions'
import { systemRequest } from '../../src/integrations/payload/requests'
import { inTransaction } from '../../src/integrations/payload/transactions'
import type { EventDocument } from '../../src/application/events'

describe('asset notifications domain', () => {
  it('maps every watchable field option to a real Assets field with matching label', () => {
    const collectFields = (fields: unknown[]): Map<string, { label?: unknown }> => {
      const found = new Map<string, { label?: unknown }>()
      for (const raw of fields) {
        if (!raw || typeof raw !== 'object') continue
        const field = raw as {
          name?: unknown
          label?: unknown
          fields?: unknown[]
          tabs?: unknown[]
        }
        if (typeof field.name === 'string') {
          found.set(field.name, { label: field.label })
        }
        if (Array.isArray(field.fields) && !field.name) {
          for (const [key, value] of collectFields(field.fields)) found.set(key, value)
        }
        if (Array.isArray(field.tabs)) {
          for (const tab of field.tabs) {
            if (
              tab &&
              typeof tab === 'object' &&
              Array.isArray((tab as { fields?: unknown[] }).fields)
            ) {
              for (const [key, value] of collectFields((tab as { fields: unknown[] }).fields)) {
                found.set(key, value)
              }
            }
          }
        }
      }
      return found
    }

    const assetFields = collectFields(Assets.fields)
    for (const option of ASSET_NOTIFICATION_FIELD_OPTIONS) {
      expect(assetFields.has(option.value), `Missing field on Assets: ${option.value}`).toBe(true)
      const declared = assetFields.get(option.value)?.label
      // `vendor` intentionally uses the descriptive alias matching src/tags/fields.ts.
      if (typeof declared === 'string' && option.value !== 'vendor') {
        expect(option.label.toLowerCase(), `Label mismatch for ${option.value}`).toBe(
          declared.toLowerCase(),
        )
      }
    }
  })

  it('excludes internal and noisy fields from watchable options and has unique values', () => {
    const values = ASSET_NOTIFICATION_FIELD_OPTIONS.map((option) => option.value)
    expect(new Set(values).size).toBe(values.length)
    for (const forbidden of [
      'id',
      'createdAt',
      'updatedAt',
      'deletedAt',
      'fieldProvenance',
      'metadataMatch',
      'identityRevision',
      'tags',
      'tagNames',
      'networkAddresses',
      'networkMACs',
      'assetType',
      'uuid',
    ]) {
      expect(values).not.toContain(forbidden)
    }
  })

  it('normalizes relationship IDs cleanly', () => {
    expect(extractRelationshipID('abc')).toBe('abc')
    expect(extractRelationshipID('  abc  ')).toBe('abc')
    expect(extractRelationshipID('   ')).toBeNull()
    expect(extractRelationshipID(42)).toBe('42')
    expect(extractRelationshipID(Number.NaN)).toBeNull()
    expect(extractRelationshipID({ id: 'rel-1' })).toBe('rel-1')
    expect(extractRelationshipID({ id: { id: 'nested' } })).toBe('nested')
    expect(extractRelationshipID({})).toBeNull()
    expect(extractRelationshipID(null)).toBeNull()
  })

  it('handles empty normalization, 0/false preservation, dates, relationships, arrays, not-applicable rows, and custom fields', () => {
    const diffNoOp = diffAssetFields(
      {
        name: 'PLC 1',
        description: undefined,
        notes: '   ',
        slotCapacity: 0,
        baselined: false,
        site: 'site-a',
        assetClass: { id: 'class-1' },
        protocols: ['s7', 'modbus-tcp', 's7'],
        purdueLevels: ['2', '1'],
        manualTags: [{ id: 'tag-b' }, 'tag-a'],
        lastSeen: '2026-01-01T12:00:00.000Z',
        manufacturedAt: new Date('2025-06-15T00:00:00Z'),
        inventoryNotApplicable: [
          { id: 'r1', field: 'hostname', reason: ' Serial only ' },
          { id: 'r2', field: 'assetNumber', reason: 'Pending' },
          { id: 'r3', field: 'hostname', reason: 'Serial only' },
          null,
          { field: ' ', reason: ' ' },
        ],
        customFields: { cf1: '', cf2: 0, cf3: false, cf4: 'same' },
        updatedAt: '2026-01-01T00:00:00.000Z',
        fieldProvenance: { name: { quality: 'human', source: 'human' } },
        metadataMatch: { status: 'matched' },
        identityRevision: 1,
        tags: ['t1'],
        tagNames: ['one'],
        networkAddresses: [{ address: '10.0.0.1' }],
        networkMACs: [{ address: '00:11:22:33:44:55' }],
      },
      {
        name: 'PLC 1',
        description: '',
        notes: null,
        slotCapacity: 0,
        baselined: false,
        site: { id: 'site-a' },
        assetClass: 'class-1',
        protocols: ['modbus-tcp', 's7'],
        purdueLevels: ['1', '2'],
        manualTags: ['tag-a', { id: 'tag-b' }],
        lastSeen: '2026-01-01T12:00:00Z',
        manufacturedAt: '2025-06-15T00:00:00.000Z',
        inventoryNotApplicable: [
          { id: 'x1', field: 'assetNumber', reason: 'Pending' },
          { id: 'x2', field: 'hostname', reason: 'Serial only' },
        ],
        customFields: { cf1: null, cf2: 0, cf3: false, cf4: 'same' },
        updatedAt: '2026-01-02T00:00:00.000Z',
        fieldProvenance: { name: { quality: 'low', source: 'other' } },
        metadataMatch: { status: 'unmatched' },
        identityRevision: 9,
        tags: ['t2'],
        tagNames: ['two'],
        networkAddresses: [{ address: '10.0.0.2' }],
        networkMACs: [{ address: 'AA:BB:CC:DD:EE:FF' }],
      },
    )
    expect(diffNoOp.builtIn).toEqual([])
    expect(diffNoOp.custom).toEqual([])
    expect(diffNoOp.siteChanged).toBe(false)

    const diffChanged = diffAssetFields(
      {
        slotCapacity: null,
        baselined: null,
        lastSeen: 'invalid-date',
        manufacturedAt: new Date(Number.NaN),
        inventoryReviewedAt: 1700000000000,
        protocols: null,
        site: 'site-a',
        inventoryNotApplicable: [{ field: 'hostname', reason: 'Old' }],
        customFields: { cfNum: null, cfBool: false, cfText: 'before' },
      },
      {
        slotCapacity: 0,
        baselined: false,
        lastSeen: '2026-02-01T00:00:00Z',
        manufacturedAt: '2026-01-01T00:00:00Z',
        protocols: ['opc-ua'],
        site: 'site-b',
        inventoryNotApplicable: [{ field: 'hostname', reason: 'New' }],
        customFields: { cfNum: 0, cfBool: true, cfText: 'after', cfExtra: { nested: true } },
      },
    )
    expect(diffChanged.siteChanged).toBe(true)
    expect(diffChanged.previousSiteID).toBe('site-a')
    expect(diffChanged.nextSiteID).toBe('site-b')
    expect(diffChanged.builtIn.map((item) => item.field)).toEqual(
      expect.arrayContaining([
        'site',
        'baselined',
        'slotCapacity',
        'protocols',
        'lastSeen',
        'manufacturedAt',
        'inventoryNotApplicable',
      ]),
    )
    expect(diffChanged.builtIn.find((item) => item.field === 'slotCapacity')).toMatchObject({
      before: '(empty)',
      after: '0',
    })
    expect(diffChanged.builtIn.find((item) => item.field === 'baselined')).toMatchObject({
      before: '(empty)',
      after: 'no',
    })
    expect(
      diffChanged.builtIn.find((item) => item.field === 'inventoryNotApplicable'),
    ).toMatchObject({
      before: 'hostname: Old',
      after: 'hostname: New',
    })
    expect(diffChanged.custom.map((item) => item.fieldID)).toEqual([
      'cfBool',
      'cfExtra',
      'cfNum',
      'cfText',
    ])
  })

  it('truncates and formats notification values and overflow messages within limits', () => {
    expect(formatNotificationValue(null)).toBe('(empty)')
    expect(formatNotificationValue([])).toBe('(empty)')
    expect(formatNotificationValue(true)).toBe('yes')
    expect(formatNotificationValue(false)).toBe('no')
    expect(formatNotificationValue(123)).toBe('123')
    expect(formatNotificationValue(['a', 'b'])).toBe('a, b')
    const longValue = 'x'.repeat(250)
    expect(formatNotificationValue(longValue).length).toBeLessThanOrEqual(MAX_VALUE_LENGTH)
    expect(truncateText('a\r\n\tb   c', 50)).toBe('a b c')

    const manyChanges = ASSET_NOTIFICATION_FIELD_OPTIONS.map((option) => ({
      field: option.value,
      label: option.label,
      rawBefore: 'a',
      rawAfter: 'b',
      before: 'a'.repeat(110),
      after: 'b'.repeat(110),
    }))
    const event = formatChangedAssetEvent({
      assetID: 'asset-1',
      assetName: 'Z'.repeat(300),
      assetSiteID: 'site-1',
      builtIn: manyChanges,
      custom: [
        { fieldID: 'cf-1', rawBefore: '1', rawAfter: '2', before: '1', after: '2' },
        { fieldID: 'deleted-cf', rawBefore: 'x', rawAfter: 'y', before: 'x', after: 'y' },
      ],
      customFieldLabels: new Map([['cf-1', 'Cabinet']]),
      targetRoles: ['r1'],
    })
    expect(event.title.length).toBeLessThanOrEqual(MAX_EVENT_TITLE_LENGTH)
    expect(event.message.length).toBeLessThanOrEqual(MAX_EVENT_MESSAGE_LENGTH)
    expect(event.message).toContain('more changed fields')
    expect(event.metadata.changedFields).not.toContain('customFields.deleted-cf')

    const created = formatNewAssetEvent({
      assetID: 'asset-2',
      assetName: '',
      assetSiteID: 'site-1',
      importSource: 'proneta',
      targetRoles: ['r1'],
    })
    expect(created.eventKey).toBe(ASSET_CREATED_EVENT_KEY)
    expect(created.title).toContain('asset-2')
    expect(created.message).toContain('proneta')

    const departure = formatSiteDepartureEvent({
      assetID: 'asset-3',
      assetName: 'Drive 7',
      previousSiteID: 'site-old',
      targetRoles: ['r-old'],
    })
    expect(departure.eventKey).toBe(ASSET_CHANGED_EVENT_KEY)
    expect(departure.link).toBeUndefined()
    expect(departure.site).toBe('site-old')
    expect(departure.metadata).toEqual({
      assetID: 'asset-3',
      changedFields: ['site'],
      event: 'transferred-out',
    })
  })

  it('validates notification settings and groups matching roles accurately', () => {
    expect(validateAssetNotificationSettings({ notifyOnFieldChange: false })).toBe(true)
    expect(
      validateAssetNotificationSettings({
        notifyOnFieldChange: true,
        watchedFields: [],
        watchedCustomFields: [],
      }),
    ).toMatch(/Select at least one/)
    expect(
      validateAssetNotificationSettings({
        notifyOnFieldChange: true,
        watchedFields: ['vendor'],
      }),
    ).toBe(true)
    expect(
      validateAssetNotificationSettings({
        notifyOnFieldChange: true,
        watchedCustomFields: [{ id: 'cf-1' }],
      }),
    ).toBe(true)

    const roles: RoleNotificationConfig[] = [
      {
        id: 'admin',
        isAdmin: true,
        notifyOnNewAsset: true,
        notifyOnFieldChange: true,
        siteIDs: [],
        watchedFields: ['vendor', 'model'],
        watchedCustomFields: [],
      },
      {
        id: 'parent',
        isAdmin: false,
        notifyOnNewAsset: true,
        notifyOnFieldChange: true,
        siteIDs: ['root'],
        watchedFields: ['vendor', 'model'],
        watchedCustomFields: [],
      },
      {
        id: 'child-vendor',
        isAdmin: false,
        notifyOnNewAsset: false,
        notifyOnFieldChange: true,
        siteIDs: ['child'],
        watchedFields: ['vendor', 'site'],
        watchedCustomFields: [],
      },
      {
        id: 'sibling',
        isAdmin: false,
        notifyOnNewAsset: true,
        notifyOnFieldChange: true,
        siteIDs: ['other'],
        watchedFields: ['vendor', 'site'],
        watchedCustomFields: [],
      },
    ]

    expect(groupRolesForNewAsset(roles, new Set(['child', 'root']))).toEqual(['admin', 'parent'])

    const diff = diffAssetFields(
      { vendor: 'A', model: 'M1', notes: 'x' },
      { vendor: 'B', model: 'M2', notes: 'y' },
    )
    const groups = groupRolesForFieldChanges(roles, new Set(['child', 'root']), diff)
    expect(groups).toHaveLength(2)
    expect(groups.find((group) => group.roleIDs.includes('admin'))?.roleIDs).toEqual([
      'admin',
      'parent',
    ])
    expect(
      groups.find((group) => group.roleIDs.includes('child-vendor'))?.builtIn.map((d) => d.field),
    ).toEqual(['vendor'])

    expect(
      groupRolesForSiteDeparture(roles, new Set(['child', 'root']), new Set(['other', 'root'])),
    ).toEqual(['child-vendor'])
  })
})

describe('asset notifications integration', () => {
  let payload: Payload
  let adminRoleID: string
  let adminUser: Record<string, unknown>
  let rootSiteTypeID: string
  let assetClassID: string
  let rootSiteID: string
  let childSiteID: string
  let siblingSiteID: string

  const createdRoleIDs: string[] = []
  const createdUserIDs: string[] = []
  const createdAssetIDs: string[] = []
  const createdCustomFieldIDs: string[] = []
  const createdSiteIDs: string[] = []

  const suffix = () => randomUUID().slice(0, 8)

  const clearEvents = async () => {
    await payload.db.collections['event-acknowledgements'].collection.deleteMany({})
    await payload.db.collections.events.collection.deleteMany({})
  }

  const resetAdminNotifications = async () => {
    await payload.update({
      collection: 'user-roles',
      id: adminRoleID,
      data: {
        emailAlerts: true,
        assetNotifications: {
          notifyOnNewAsset: false,
          notifyOnFieldChange: false,
          watchedFields: [],
          watchedCustomFields: [],
        },
      },
      overrideAccess: true,
    })
  }

  const createRole = async (data: Record<string, unknown>) => {
    const role = await payload.create({
      collection: 'user-roles',
      data: { name: `Role-${suffix()}`, ...data } as never,
      overrideAccess: true,
    })
    createdRoleIDs.push(String(role.id))
    return role
  }

  const createUser = async (roleID: string, emailPrefix: string) => {
    const user = await payload.create({
      collection: 'users',
      data: {
        email: `${emailPrefix}-${suffix()}@example.test`,
        name: emailPrefix,
        password: 'TestPassword!12345',
        role: roleID,
      },
      overrideAccess: true,
    })
    createdUserIDs.push(String(user.id))
    return user
  }

  const createAsset = async (
    data: Record<string, unknown> = {},
    context?: Record<string, unknown>,
  ) => {
    const asset = await payload.create({
      collection: 'assets',
      ...(context ? { context } : {}),
      data: {
        assetClass: assetClassID,
        name: `Asset-${suffix()}`,
        site: childSiteID,
        status: 'online',
        ...data,
      } as never,
      overrideAccess: true,
    })
    createdAssetIDs.push(String(asset.id))
    return asset
  }

  beforeAll(async () => {
    payload = await getPayload({ config })
    const adminRole = await ensureAdminRole(payload)
    adminRoleID = String(adminRole.id)

    adminUser = (await payload.create({
      collection: 'users',
      data: {
        email: `admin-notif-${suffix()}@example.test`,
        name: 'Notif Admin',
        password: 'TestPassword!12345',
        role: adminRoleID,
      },
      overrideAccess: true,
    })) as unknown as Record<string, unknown>

    const siteTypes = await payload.find({
      collection: 'site-types',
      limit: 1,
      overrideAccess: true,
      where: { isa95Element: { equals: 'site' } },
    })
    rootSiteTypeID = String(siteTypes.docs[0].id)

    const importableTypes = await payload.find({
      collection: 'site-types',
      limit: 1,
      overrideAccess: true,
      where: { blockImports: { equals: false } },
    })
    const importableSiteTypeID = String(importableTypes.docs[0].id)

    const assetClasses = await payload.find({
      collection: 'asset-classes',
      limit: 1,
      overrideAccess: true,
    })
    assetClassID = String(assetClasses.docs[0].id)

    const root = await payload.create({
      collection: 'sites',
      data: { name: `Root-${suffix()}`, type: rootSiteTypeID },
      overrideAccess: true,
    })
    rootSiteID = String(root.id)
    createdSiteIDs.push(rootSiteID)

    const child = await payload.create({
      collection: 'sites',
      data: { name: `Child-${suffix()}`, parent: rootSiteID, type: importableSiteTypeID },
      overrideAccess: true,
    })
    childSiteID = String(child.id)
    createdSiteIDs.push(childSiteID)

    const sibling = await payload.create({
      collection: 'sites',
      data: { name: `Sibling-${suffix()}`, type: importableSiteTypeID },
      overrideAccess: true,
    })
    siblingSiteID = String(sibling.id)
    createdSiteIDs.push(siblingSiteID)
  }, 60_000)

  beforeEach(async () => {
    vi.restoreAllMocks()
    await clearEvents()
    await resetAdminNotifications()
    for (const id of createdUserIDs.splice(0)) {
      await payload.delete({ collection: 'users', id, overrideAccess: true }).catch(() => {})
    }
    for (const id of createdRoleIDs.splice(0)) {
      await payload.delete({ collection: 'user-roles', id, overrideAccess: true }).catch(() => {})
    }
    await payload.updateGlobal({
      slug: 'application-settings',
      data: { email: { enabled: false } } as never,
      overrideAccess: true,
    })
  })

  afterAll(async () => {
    await clearEvents()
    for (const id of createdAssetIDs.splice(0)) {
      await payload.delete({ collection: 'assets', id, overrideAccess: true }).catch(() => {})
    }
    for (const id of createdCustomFieldIDs.splice(0)) {
      await payload.delete({ collection: 'asset-fields', id, overrideAccess: true }).catch(() => {})
    }
    for (const id of createdUserIDs.splice(0)) {
      await payload.delete({ collection: 'users', id, overrideAccess: true }).catch(() => {})
    }
    if (adminUser?.id) {
      await payload
        .delete({ collection: 'users', id: String(adminUser.id), overrideAccess: true })
        .catch(() => {})
    }
    for (const id of createdRoleIDs.splice(0)) {
      await payload.delete({ collection: 'user-roles', id, overrideAccess: true }).catch(() => {})
    }
    for (const id of [...createdSiteIDs].reverse()) {
      await payload.delete({ collection: 'sites', id, overrideAccess: true }).catch(() => {})
    }
  }, 30_000)

  it('defaults all asset notifications to off (including Admin) and preserves Admin settings across ensureAdminRole', async () => {
    const adminRole = await payload.findByID({
      collection: 'user-roles',
      id: adminRoleID,
      depth: 0,
      overrideAccess: true,
    })
    expect(adminRole.assetNotifications).toMatchObject({
      notifyOnNewAsset: false,
      notifyOnFieldChange: false,
      watchedFields: [],
    })

    const role = await createRole({})
    expect(role.assetNotifications).toMatchObject({
      notifyOnNewAsset: false,
      notifyOnFieldChange: false,
      watchedFields: [],
    })

    await payload.update({
      collection: 'user-roles',
      id: adminRoleID,
      data: {
        assetNotifications: {
          notifyOnNewAsset: true,
          notifyOnFieldChange: true,
          watchedFields: ['status'],
        },
      },
      overrideAccess: true,
    })
    await ensureAdminRole(payload)
    const reloaded = await payload.findByID({
      collection: 'user-roles',
      id: adminRoleID,
      depth: 0,
      overrideAccess: true,
    })
    expect(reloaded.assetNotifications).toMatchObject({
      notifyOnNewAsset: true,
      notifyOnFieldChange: true,
      watchedFields: ['status'],
    })
  })

  it('validates watched fields when notifyOnFieldChange is enabled (create and partial update)', async () => {
    await expect(
      payload.create({
        collection: 'user-roles',
        data: {
          name: `Invalid-${suffix()}`,
          assetNotifications: { notifyOnFieldChange: true, watchedFields: [] },
        } as never,
        overrideAccess: true,
      }),
    ).rejects.toThrow(/Select at least one/)

    const role = await createRole({
      assetNotifications: { notifyOnFieldChange: true, watchedFields: ['vendor'] },
    })

    await expect(
      payload.update({
        collection: 'user-roles',
        id: role.id,
        data: { assetNotifications: { watchedFields: [] } },
        overrideAccess: true,
      }),
    ).rejects.toThrow(/Select at least one/)

    const updated = await payload.update({
      collection: 'user-roles',
      id: role.id,
      data: { assetNotifications: { notifyOnFieldChange: true } },
      overrideAccess: true,
    })
    expect(updated.assetNotifications?.watchedFields).toEqual(['vendor'])
  })

  it('exits fast with zero events when no roles subscribe', async () => {
    await createRole({})
    const asset = await createAsset({ vendor: 'Siemens' })
    await payload.update({
      collection: 'assets',
      id: asset.id,
      data: { vendor: 'ABB', model: 'AC500' },
      overrideAccess: true,
    })
    const events = await payload.find({ collection: 'events', overrideAccess: true })
    expect(events.totalDocs).toBe(0)
  })

  it('notifies new assets with descendant inheritance, Admin opt-in bell delivery, and exact role scoping', async () => {
    const parentRole = await createRole({
      permissions: [{ site: rootSiteID, access: 'read' }],
      assetNotifications: { notifyOnNewAsset: true },
    })
    const siblingRole = await createRole({
      permissions: [{ site: siblingSiteID, access: 'read' }],
      assetNotifications: { notifyOnNewAsset: true },
    })
    await payload.update({
      collection: 'user-roles',
      id: adminRoleID,
      data: { assetNotifications: { notifyOnNewAsset: true } },
      overrideAccess: true,
    })

    const asset = await createAsset({ name: 'Switch Core', importSource: 'proneta' })
    const events = await payload.find({
      collection: 'events',
      depth: 0,
      overrideAccess: true,
    })
    expect(events.totalDocs).toBe(1)
    const event = events.docs[0]
    expect(event.category).toBe('inventory')
    expect(event.audience).toBe('roles')
    expect(event.eventKey).toBe(ASSET_CREATED_EVENT_KEY)
    expect(event.site).toBe(childSiteID)
    expect(event.link).toBe(`/admin/collections/assets/${asset.id}`)
    expect(event.sourceCollection).toBe('assets')
    expect(event.sourceDocumentID).toBe(asset.id)
    expect(event.message).toContain('proneta')
    expect((event.targetRoles as string[]).sort()).toEqual(
      [adminRoleID, String(parentRole.id)].sort(),
    )
    expect(event.targetRoles).not.toContain(String(siblingRole.id))

    const adminReq = await createLocalReq(
      { user: { ...adminUser, collection: 'users' } as never },
      payload,
    )
    const inbox = await listUnacknowledgedEvents(adminReq)
    expect(inbox.events.map((item) => item.id)).toContain(String(event.id))
  })

  it('groups roles by identical matched-field signature with zero duplicates and handles custom fields', async () => {
    const customField = await payload.create({
      collection: 'asset-fields',
      data: { label: `Rack-${suffix()}`, type: 'text' },
      overrideAccess: true,
    })
    createdCustomFieldIDs.push(String(customField.id))

    const deletedField = await payload.create({
      collection: 'asset-fields',
      data: { label: `Temp-${suffix()}`, type: 'text' },
      overrideAccess: true,
    })
    const deletedFieldID = String(deletedField.id)

    const roleA = await createRole({
      permissions: [{ site: rootSiteID, access: 'read' }],
      assetNotifications: {
        notifyOnFieldChange: true,
        watchedFields: ['vendor', 'model'],
      },
    })
    const roleB = await createRole({
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: {
        notifyOnFieldChange: true,
        watchedFields: ['vendor', 'model'],
      },
    })
    const roleC = await createRole({
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: {
        notifyOnFieldChange: true,
        watchedFields: ['vendor'],
        watchedCustomFields: [String(customField.id), deletedFieldID],
      },
    })
    const roleD = await createRole({
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: {
        notifyOnFieldChange: true,
        watchedFields: ['firmwareVersion'],
      },
    })

    await payload.delete({ collection: 'asset-fields', id: deletedFieldID, overrideAccess: true })

    const asset = await createAsset({
      vendor: 'Siemens',
      model: 'S7-1500',
      notes: 'initial',
      customFields: { [String(customField.id)]: 'R1' },
    })

    await payload.update({
      collection: 'assets',
      id: asset.id,
      data: {
        vendor: 'Rockwell',
        model: 'ControlLogix',
        notes: 'changed-secret',
        customFields: { [String(customField.id)]: 'R2' },
      },
      overrideAccess: true,
    })

    const events = await payload.find({
      collection: 'events',
      depth: 0,
      overrideAccess: true,
    })
    expect(events.totalDocs).toBe(2)

    const groupAB = events.docs.find((event) =>
      (event.targetRoles as string[]).includes(String(roleA.id)),
    )!
    expect((groupAB.targetRoles as string[]).sort()).toEqual(
      [String(roleA.id), String(roleB.id)].sort(),
    )
    expect(groupAB.message).toContain('Vendor / manufacturer: Siemens -> Rockwell')
    expect(groupAB.message).toContain('Model: S7-1500 -> ControlLogix')
    expect(groupAB.message).not.toContain('changed-secret')
    expect(groupAB.message).not.toContain(customField.label)

    const groupC = events.docs.find((event) =>
      (event.targetRoles as string[]).includes(String(roleC.id)),
    )!
    expect(groupC.targetRoles).toEqual([String(roleC.id)])
    expect(groupC.message).toContain('Vendor / manufacturer: Siemens -> Rockwell')
    expect(groupC.message).toContain(`${customField.label}: R1 -> R2`)
    expect(groupC.message).not.toContain('Model:')
    expect(groupC.message).not.toContain(deletedFieldID)

    expect(
      events.docs.some((event) => (event.targetRoles as string[]).includes(String(roleD.id))),
    ).toBe(false)

    // Saving unchanged fields emits nothing.
    await payload.update({
      collection: 'assets',
      id: asset.id,
      data: { vendor: 'Rockwell', model: 'ControlLogix' },
      overrideAccess: true,
    })
    const afterNoOp = await payload.find({ collection: 'events', overrideAccess: true })
    expect(afterNoOp.totalDocs).toBe(2)
  })

  it('prevents cross-site leakage on site transfers', async () => {
    const sourceOnlyRole = await createRole({
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: { notifyOnFieldChange: true, watchedFields: ['site', 'notes'] },
    })
    const sourceNoSiteWatch = await createRole({
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: { notifyOnFieldChange: true, watchedFields: ['notes'] },
    })
    const destRole = await createRole({
      permissions: [{ site: siblingSiteID, access: 'read' }],
      assetNotifications: { notifyOnFieldChange: true, watchedFields: ['site', 'notes'] },
    })

    const asset = await createAsset({ name: 'Transfer PLC', notes: 'secret-note' })
    const adminReq = await createLocalReq(
      { user: { ...adminUser, collection: 'users' } as never },
      payload,
    )
    await performIdentityAction(
      String(asset.id),
      { action: 'transfer', site: siblingSiteID, reason: 'Moved plant' },
      adminReq,
    )

    const events = await payload.find({ collection: 'events', depth: 0, overrideAccess: true })
    expect(events.totalDocs).toBe(2)

    const departure = events.docs.find((event) => event.site === childSiteID)!
    expect(departure.targetRoles).toEqual([String(sourceOnlyRole.id)])
    expect(departure.link).toBeFalsy()
    expect(departure.message).not.toContain(siblingSiteID)
    expect(departure.message).not.toContain('secret-note')
    expect(departure.metadata).toMatchObject({ event: 'transferred-out', changedFields: ['site'] })

    const arrival = events.docs.find((event) => event.site === siblingSiteID)!
    expect(arrival.targetRoles).toEqual([String(destRole.id)])
    expect(arrival.link).toBe(`/admin/collections/assets/${asset.id}`)
    expect(arrival.message).toContain(`Site: ${childSiteID} -> ${siblingSiteID}`)

    expect(
      events.docs.some((event) =>
        (event.targetRoles as string[]).includes(String(sourceNoSiteWatch.id)),
      ),
    ).toBe(false)
  })

  it('suppresses notifications on internal skip flags, manual endpoint projection, and migrateIdentity', async () => {
    await createRole({
      permissions: [{ site: rootSiteID, access: 'read' }],
      assetNotifications: {
        notifyOnNewAsset: true,
        notifyOnFieldChange: true,
        watchedFields: ['ipAddress', 'vendor', 'physicalKind'],
      },
    })

    const asset = await createAsset({ vendor: 'Siemens' })
    await clearEvents()

    for (const flag of ASSET_NOTIFICATION_SKIP_CONTEXT_FLAGS) {
      await payload.update({
        collection: 'assets',
        id: asset.id,
        context: { [flag]: true },
        data: { vendor: `V-${flag}` },
        overrideAccess: true,
      })
    }
    expect((await payload.find({ collection: 'events', overrideAccess: true })).totalDocs).toBe(0)

    // Manual IP edit fires syncManualEndpoint -> syncEndpointProjection (networkProjection: true).
    await payload.update({
      collection: 'assets',
      id: asset.id,
      data: { ipAddress: '10.1.2.3' },
      overrideAccess: true,
    })
    const afterIP = await payload.find({ collection: 'events', overrideAccess: true })
    expect(afterIP.totalDocs).toBe(1)

    await clearEvents()
    const adminReq = await createLocalReq(
      { user: { ...adminUser, collection: 'users' } as never },
      payload,
    )
    const migrateReq = Object.assign(adminReq, {
      json: async () => ({ apply: true, page: 1 }),
    }) as PayloadRequest
    await migrateIdentity(migrateReq)
    expect((await payload.find({ collection: 'events', overrideAccess: true })).totalDocs).toBe(0)
  })

  it('respects emailAlerts, survives SMTP/notification failures, and defers emails cleanly', async () => {
    await payload.updateGlobal({
      slug: 'application-settings',
      data: {
        email: {
          enabled: true,
          host: 'smtp.example.test',
          fromAddress: 'otserver@example.test',
        },
      } as never,
      overrideAccess: true,
    })

    const emailOnRole = await createRole({
      emailAlerts: true,
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: { notifyOnNewAsset: true },
    })
    const emailOffRole = await createRole({
      emailAlerts: false,
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: { notifyOnNewAsset: true },
    })
    const userOn = await createUser(String(emailOnRole.id), 'email-on')
    await createUser(String(emailOffRole.id), 'email-off')

    const sendSpy = vi
      .spyOn(payload, 'sendEmail')
      .mockResolvedValue({ sent: true, skipped: false } as never)

    await createAsset({ name: 'Email Asset' })
    expect(sendSpy).toHaveBeenCalledTimes(1)
    expect(sendSpy.mock.calls[0][0].to).toBe(userOn.email)

    // Failing SMTP must not roll back asset creation.
    sendSpy.mockRejectedValueOnce(new Error('SMTP down'))
    const resilient = await createAsset({ name: 'Resilient Asset' })
    expect(resilient.id).toBeTruthy()

    // Deferred email queue skips inline send and flushes afterwards without throwing.
    sendSpy.mockClear()
    const deferred: EventDocument[] = []
    const req = await systemRequest(payload, { deferredEventEmails: deferred })
    await inTransaction(req, async () => {
      await notifyAssetChange({
        context: {},
        doc: { id: String(resilient.id), name: 'Deferred Asset', site: childSiteID },
        operation: 'create',
        previousDoc: {},
        req,
      } as never)
    })
    expect(sendSpy).not.toHaveBeenCalled()
    expect(deferred).toHaveLength(1)

    sendSpy.mockRejectedValueOnce(new Error('Deferred SMTP fail'))
    await flushDeferredEventEmails(payload, deferred)
    expect(sendSpy).toHaveBeenCalledTimes(1)

    // Notification query failure inside hook must never throw.
    const findSpy = vi.spyOn(payload, 'find').mockRejectedValueOnce(new Error('DB boom'))
    const warnSpy = vi.spyOn(payload.logger, 'warn')
    const hookResult = await notifyAssetChange({
      context: {},
      doc: { id: String(resilient.id), name: 'Safe Asset', site: childSiteID },
      operation: 'create',
      previousDoc: {},
      req: await systemRequest(payload),
    } as never)
    expect(hookResult.id).toBe(String(resilient.id))
    expect(warnSpy).toHaveBeenCalled()
    findSpy.mockRestore()
  })

  it('emits new-asset notifications with import caching and deferred email flush during imports', async () => {
    await payload.updateGlobal({
      slug: 'application-settings',
      data: {
        email: {
          enabled: true,
          host: 'smtp.example.test',
          fromAddress: 'otserver@example.test',
        },
        queuedImports: 'enabled',
      } as never,
      overrideAccess: true,
    })

    const role = await createRole({
      emailAlerts: true,
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: { notifyOnNewAsset: true },
    })
    const recipient = await createUser(String(role.id), 'import-recip')

    const sendSpy = vi
      .spyOn(payload, 'sendEmail')
      .mockResolvedValue({ sent: true, skipped: false } as never)

    const pronetaXML = `
      <Topology PronetaVersion="3.8">
        <DeviceCollection>
          <Device>
            <NameOfStation>Imported PLC</NameOfStation>
            <IPAddress>192.0.2.50</IPAddress>
            <MAC>02:00:00:00:00:50</MAC>
            <Manufacturer>Siemens</Manufacturer>
            <DeviceType>S7-1200</DeviceType>
          </Device>
          <Device>
            <NameOfStation>Imported PLC 2</NameOfStation>
            <IPAddress>192.0.2.52</IPAddress>
            <MAC>02:00:00:00:00:52</MAC>
            <Manufacturer>Siemens</Manufacturer>
            <DeviceType>S7-1500</DeviceType>
          </Device>
        </DeviceCollection>
      </Topology>
    `
    const bytes = Buffer.from(pronetaXML, 'utf8')

    const adminReq = await createLocalReq(
      { user: { ...adminUser, collection: 'users' } as never },
      payload,
    )
    const importDoc = await payload.create({
      collection: 'asset-imports',
      context: { skipAssetImport: true },
      data: {
        name: `Import-${suffix()}`,
        site: childSiteID,
        source: 'proneta',
        sourceVersion: '3.8',
        status: 'pending',
      },
      file: {
        data: bytes,
        mimetype: 'application/xml',
        name: `import-${suffix()}.xml`,
        size: bytes.length,
      },
      overrideAccess: true,
      req: adminReq,
    })

    await inTransaction(adminReq, async () => {
      await processImport({
        doc: importDoc,
        data: bytes,
        req: adminReq,
        throwValidationErrors: true,
      })
      // Must NOT send SMTP while transaction is still uncommitted.
      expect(sendSpy).not.toHaveBeenCalled()
    })

    await vi.waitFor(() => {
      expect(sendSpy).toHaveBeenCalledTimes(2)
    })
    const events = await payload.find({ collection: 'events', depth: 0, overrideAccess: true })
    expect(events.totalDocs).toBe(2)
    expect(events.docs.every((event) => event.eventKey === ASSET_CREATED_EVENT_KEY)).toBe(true)
    expect(events.docs.every((event) => event.message.includes('proneta'))).toBe(true)
    expect(sendSpy.mock.calls.map((call) => call[0].to)).toEqual([recipient.email, recipient.email])

    // Verify rolled-back import transaction sends ZERO emails.
    await clearEvents()
    sendSpy.mockClear()
    const rollbackXML = `
      <Topology PronetaVersion="3.8">
        <DeviceCollection>
          <Device>
            <NameOfStation>Rollback PLC</NameOfStation>
            <IPAddress>192.0.2.99</IPAddress>
            <MAC>02:00:00:00:00:99</MAC>
            <Manufacturer>Siemens</Manufacturer>
            <DeviceType>S7-1200</DeviceType>
          </Device>
        </DeviceCollection>
      </Topology>
    `
    const rollbackBytes = Buffer.from(rollbackXML, 'utf8')
    const rollbackReq = await createLocalReq(
      { user: { ...adminUser, collection: 'users' } as never },
      payload,
    )
    const rollbackImportDoc = await payload.create({
      collection: 'asset-imports',
      context: { skipAssetImport: true },
      data: {
        name: `Rollback-${suffix()}`,
        site: childSiteID,
        source: 'proneta',
        sourceVersion: '3.8',
        status: 'pending',
      },
      file: {
        data: rollbackBytes,
        mimetype: 'application/xml',
        name: `rollback-${suffix()}.xml`,
        size: rollbackBytes.length,
      },
      overrideAccess: true,
      req: rollbackReq,
    })
    await expect(
      inTransaction(rollbackReq, async () => {
        await processImport({
          doc: rollbackImportDoc,
          data: rollbackBytes,
          req: rollbackReq,
          throwValidationErrors: true,
        })
        throw new Error('Force rollback after import')
      }),
    ).rejects.toThrow('Force rollback after import')
    // Wait a tick for the session 'ended' listener to check MongoDB and skip aborted events.
    await new Promise((resolve) => setTimeout(resolve, 50))
    expect(sendSpy).not.toHaveBeenCalled()
    expect((await payload.find({ collection: 'events', overrideAccess: true })).totalDocs).toBe(0)

    // Verify flushCommittedEventEmails handles errors non-throwingly.
    const findByIDSpy = vi
      .spyOn(payload, 'findByID')
      .mockRejectedValueOnce(new Error('Lookup fail'))
    await flushCommittedEventEmails(payload, [
      {
        id: '000000000000000000000000',
        audience: 'roles',
        category: 'inventory',
        createdAt: new Date().toISOString(),
        message: 'msg',
        severity: 'info',
        title: 'title',
      },
    ])
    findByIDSpy.mockRestore()

    // Verify queued import path also flushes deferred emails post-commit.
    await clearEvents()
    sendSpy.mockClear()
    const pronetaXML2 = `
      <Topology PronetaVersion="3.8">
        <DeviceCollection>
          <Device>
            <NameOfStation>Queued Imported PLC</NameOfStation>
            <IPAddress>192.0.2.51</IPAddress>
            <MAC>02:00:00:00:00:51</MAC>
            <Manufacturer>ABB</Manufacturer>
            <DeviceType>PM583</DeviceType>
          </Device>
        </DeviceCollection>
      </Topology>
    `
    const uploadBytes = Buffer.from(pronetaXML2, 'utf8')
    const queuedDoc = await payload.create({
      collection: 'asset-imports',
      data: {
        executionMode: 'queued',
        name: `Queued-${suffix()}`,
        site: childSiteID,
        source: 'proneta',
        sourceVersion: '3.8',
        status: 'pending',
      },
      file: {
        data: uploadBytes,
        mimetype: 'application/xml',
        name: `queued-${suffix()}.xml`,
        size: uploadBytes.length,
      },
      overrideAccess: false,
      user: adminUser as never,
    })
    const storedQueuedDoc = await payload.findByID({
      collection: 'asset-imports',
      id: String(queuedDoc.id),
      depth: 0,
      overrideAccess: true,
    })
    await executeQueuedImport(payload, String(storedQueuedDoc.id), String(storedQueuedDoc.jobID), 0)
    const queuedEvents = await payload.find({
      collection: 'events',
      depth: 0,
      overrideAccess: true,
    })
    expect(queuedEvents.totalDocs).toBe(1)
    expect(queuedEvents.docs[0].message).toContain('Queued Imported PLC')
    expect(sendSpy).toHaveBeenCalledTimes(1)
  })

  it('handles defensive edge cases in notifyAssetChange cleanly', async () => {
    const missingField = await payload.create({
      collection: 'asset-fields',
      data: { label: `Gone-${suffix()}`, type: 'text' },
      overrideAccess: true,
    })
    const missingFieldID = String(missingField.id)

    await createRole({
      permissions: [{ site: siblingSiteID, access: 'read' }],
      assetNotifications: { notifyOnNewAsset: true },
    })

    const req = await systemRequest(payload)
    // Non-create/non-update operations exit cleanly.
    await notifyAssetChange({
      context: {},
      doc: { id: 'a1', site: childSiteID },
      operation: 'delete',
      previousDoc: {},
      req,
    } as never)
    // Missing site on create exits cleanly.
    await notifyAssetChange({
      context: {},
      doc: { id: 'a2', name: 'No Site' },
      operation: 'create',
      previousDoc: {},
      req,
    } as never)
    // Nonexistent site on create exits cleanly.
    await notifyAssetChange({
      context: {},
      doc: { id: 'a3', name: 'Missing Site', site: '000000000000000000000000' },
      operation: 'create',
      previousDoc: {},
      req,
    } as never)
    // Site with no matching new-asset roles exits cleanly.
    await notifyAssetChange({
      context: {},
      doc: { id: 'a4', name: 'Unwatched Site', site: childSiteID },
      operation: 'create',
      previousDoc: {},
      req,
    } as never)
    // Update when only notifyOnNewAsset roles exist exits cleanly.
    await notifyAssetChange({
      context: {},
      doc: { id: 'a5', name: 'New', site: siblingSiteID },
      operation: 'update',
      previousDoc: { id: 'a5', name: 'Old', site: siblingSiteID },
      req,
    } as never)

    await createRole({
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: {
        notifyOnFieldChange: true,
        watchedCustomFields: [missingFieldID],
      },
    })
    await payload.delete({ collection: 'asset-fields', id: missingFieldID, overrideAccess: true })

    // Only a deleted custom field changed -> exits cleanly with no event.
    await notifyAssetChange({
      context: {},
      doc: { id: 'a6', site: childSiteID, customFields: { [missingFieldID]: 'new' } },
      operation: 'update',
      previousDoc: { id: 'a6', site: childSiteID, customFields: { [missingFieldID]: 'old' } },
      req,
    } as never)

    // Update with missing site / nonexistent site exits cleanly.
    await notifyAssetChange({
      context: {},
      doc: { id: 'a7', name: 'After' },
      operation: 'update',
      previousDoc: { id: 'a7', name: 'Before' },
      req,
    } as never)
    await notifyAssetChange({
      context: {},
      doc: { id: 'a8', name: 'After', site: '000000000000000000000000' },
      operation: 'update',
      previousDoc: { id: 'a8', name: 'Before', site: '000000000000000000000000' },
      req,
    } as never)

    // Site transfer where no role watches site emits zero events.
    await notifyAssetChange({
      context: {},
      doc: { id: 'a9', site: siblingSiteID, name: 'After' },
      operation: 'update',
      previousDoc: { id: 'a9', site: childSiteID, name: 'Before' },
      req,
    } as never)

    expect((await payload.find({ collection: 'events', overrideAccess: true })).totalDocs).toBe(0)

    // Custom field caching under importReuse executes cleanly on repeated calls.
    const keptField = await payload.create({
      collection: 'asset-fields',
      data: { label: `Kept-${suffix()}`, type: 'text' },
      overrideAccess: true,
    })
    createdCustomFieldIDs.push(String(keptField.id))
    await createRole({
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: {
        notifyOnFieldChange: true,
        watchedCustomFields: [String(keptField.id)],
      },
    })
    const reuseReq = await systemRequest(payload, { importReuse: true })
    for (const val of ['v1', 'v2']) {
      await notifyAssetChange({
        context: {},
        doc: { id: 'a10', site: childSiteID, customFields: { [String(keptField.id)]: val } },
        operation: 'update',
        previousDoc: { id: 'a10', site: childSiteID, customFields: {} },
        req: reuseReq,
      } as never)
    }
    expect((await payload.find({ collection: 'events', overrideAccess: true })).totalDocs).toBe(2)

    // Non-matching array / non-string custom field ids are ignored cleanly in role normalization.
    const malformedRole = await createRole({
      permissions: [{ site: childSiteID, access: 'read' }],
      assetNotifications: {
        notifyOnFieldChange: true,
        watchedFields: ['vendor'],
      },
    })
    await payload.db.collections['user-roles'].collection.updateOne(
      { _id: new payload.db.connection.base.Types.ObjectId(String(malformedRole.id)) },
      { $set: { 'assetNotifications.watchedFields': ['vendor', 123, 'bogus'] } },
    )
    await notifyAssetChange({
      context: {},
      doc: { id: 'a11', site: childSiteID, vendor: 'ABB' },
      operation: 'update',
      previousDoc: { id: 'a11', site: childSiteID, vendor: 'Siemens' },
      req,
    } as never)
    expect((await payload.find({ collection: 'events', overrideAccess: true })).totalDocs).toBe(3)
  })
})
