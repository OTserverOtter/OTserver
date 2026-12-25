import config from '@/payload.config'
import { siteTypeID } from '../siteType'
import { randomUUID } from 'node:crypto'
import { beforeAll, describe, expect, it } from 'vitest'
import { createLocalReq, getPayload, type Payload } from 'payload'
import { ensureAssetClass, initializeAssetClasses } from '../../src/collections/AssetClasses'
import { ensureAdminRole, initializeAuthorization } from '../../src/collections/UserRoles'
import { migrations } from '../../src/migrations'

let payload: Payload
const otterProtocolDefaults = migrations.find(
  ({ name }) => name === '20261121_150000_otter_protocol_defaults',
)!
const otterPassiveDefaults = migrations.find(
  ({ name }) => name === '20261210_120000_otter_passive_defaults',
)!
const otterModbusDefaults = migrations.find(
  ({ name }) => name === '20261211_120000_otter_modbus_defaults',
)!
const otterSelfReportDefaults = migrations.find(
  ({ name }) => name === '20261211_150000_otter_self_report_defaults',
)!
const otterMicroOtterDefaults = migrations.find(
  ({ name }) => name === '20261212_120000_otter_micro_otter_defaults',
)!
const otterMelsecDefaults = migrations.find(
  ({ name }) => name === '20261220_090000_otter_melsec_defaults',
)!
const otterDpwsDefaults = migrations.find(
  ({ name }) => name === '20261223_090000_otter_dpws_defaults',
)!
const otterMdnsDefaults = migrations.find(
  ({ name }) => name === '20261223_150000_otter_mdns_defaults',
)!
const otterMelsecSingleToggle = migrations.find(
  ({ name }) => name === '20261223_220000_otter_melsec_single_toggle',
)!
const legacyMigrations = migrations.filter(
  (migration) =>
    migration !== otterProtocolDefaults &&
    migration !== otterPassiveDefaults &&
    migration !== otterModbusDefaults &&
    migration !== otterSelfReportDefaults &&
    migration !== otterMicroOtterDefaults &&
    migration !== otterMelsecDefaults &&
    migration !== otterDpwsDefaults &&
    migration !== otterMdnsDefaults &&
    migration !== otterMelsecSingleToggle &&
    migration.name !== '20261206_120000_vulnerability_applicability' &&
    migration.name !== '20261206_180000_potential_vulnerability_count' &&
    migration.name !== '20261206_200000_csaf_all_versions',
)

beforeAll(async () => {
  payload = await getPayload({ config })
})

describe('versioned legacy identity migration', () => {
  it('leaves legacy rows unchanged at startup and migrates populated rows explicitly', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Legacy migration ${randomUUID()}`, type: await siteTypeID(payload) },
    })
    const childSite = await payload.create({
      collection: 'sites',
      data: {
        name: `Legacy child ${randomUUID()}`,
        parent: site.id,
        type: await siteTypeID(payload),
      },
    })
    const adminRole = await ensureAdminRole(payload)
    const user = await payload.create({
      collection: 'users',
      data: {
        email: `legacy-migration-${randomUUID()}@example.test`,
        name: 'Legacy user',
        password: randomUUID(),
        role: adminRole.id,
      },
    })
    const initialClass = await ensureAssetClass(payload, 'other')
    const asset = await payload.create({
      collection: 'assets',
      data: {
        assetClass: initialClass.id,
        name: 'Legacy PLC',
        site: site.id,
        status: 'unknown',
      },
    })

    try {
      const ObjectId = payload.db.connection.base.Types.ObjectId
      for (const [id, type] of [
        [site.id, 'Plant'],
        [childSite.id, 'Bespoke work cell'],
      ]) {
        await payload.db.collections.sites.collection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { type } },
        )
      }
      await payload.db.collections.users.updateOne({ _id: user.id }, { $unset: { role: '' } })
      await payload.db.collections.assets.collection.updateOne(
        { _id: new ObjectId(asset.id) },
        {
          $set: {
            assetType: 'plc',
            criticality: 'low',
            fieldProvenance: { assetType: { quality: 'medium', source: 'nmap' } },
          },
          $unset: { assetClass: '' },
        },
      )
      expect(
        await payload.db.collections.assets.collection.findOne(
          { _id: new ObjectId(asset.id) },
          { projection: { criticality: 1 } },
        ),
      ).toMatchObject({ criticality: 'low' })
      expect(
        await payload.db.collections.tags.collection.findOne({ systemKey: 'criticality-low' }),
      ).not.toBeNull()
      await initializeAssetClasses(payload)
      await initializeAuthorization(payload)
      const legacyAsset = (await payload.db.collections.assets
        .findById(asset.id)
        .select({ assetClass: 1 })
        .lean()) as unknown as Record<string, unknown> | null
      const legacyUser = (await payload.db.collections.users
        .findById(user.id)
        .select({ role: 1 })
        .lean()) as unknown as Record<string, unknown> | null
      expect(legacyAsset).not.toHaveProperty('assetClass')
      expect(legacyUser).not.toHaveProperty('role')

      await payload.db.migrate({ migrations: legacyMigrations as never })
      const fallbackType = await siteTypeID(payload, 'to-be-changed')
      for (const id of [site.id, childSite.id]) {
        const migratedSite = await payload.findByID({ collection: 'sites', id, depth: 0 })
        expect(migratedSite.type).toBe(fallbackType)
        expect(migratedSite).not.toHaveProperty('legacyType')
      }
      const siteAudit = await payload.find({
        collection: 'audit-logs',
        where: {
          and: [
            { targetCollection: { equals: 'sites' } },
            { documentID: { equals: childSite.id } },
            { actorName: { equals: 'Versioned migration' } },
          ],
        },
      })
      expect(siteAudit.docs[0]).toMatchObject({
        site: childSite.id,
        changes: { type: { before: 'Bespoke work cell', after: fallbackType } },
      })
      await payload.db.migrate({ migrations: legacyMigrations as never })

      const migratedAsset = (await payload.db.collections.assets
        .findById(asset.id)
        .lean()) as unknown as Record<string, unknown> | null
      const migratedUser = (await payload.db.collections.users
        .findById(user.id)
        .lean()) as unknown as Record<string, unknown> | null
      expect(migratedAsset).not.toBeNull()
      expect(migratedUser).not.toBeNull()
      expect(String(migratedAsset!.assetClass)).toBe((await ensureAssetClass(payload, 'plc')).id)
      expect(migratedAsset!.fieldProvenance).toMatchObject({
        assetClass: { quality: 'medium', source: 'nmap' },
      })
      const lowTag = await payload.find({
        collection: 'tags',
        depth: 0,
        limit: 1,
        where: { systemKey: { equals: 'criticality-low' } },
      })
      expect(migratedAsset).not.toHaveProperty('criticality')
      expect((migratedAsset!.manualTags as unknown[]).map(String)).toContain(lowTag.docs[0]!.id)
      expect(migratedAsset!.assetType).toBeFalsy()
      expect(String(migratedUser?.role)).toBe(adminRole.id)
      const auditCount = await payload.count({
        collection: 'audit-logs',
        where: {
          and: [{ targetCollection: { equals: 'assets' } }, { documentID: { equals: asset.id } }],
        },
      })
      expect(auditCount.totalDocs).toBeGreaterThan(0)
      const migrationArgs = {
        payload,
        req: await createLocalReq({}, payload),
        session: undefined,
      }
      const baseline = migrations[0]!
      await baseline.up(migrationArgs as never)
      await baseline.down(migrationArgs as never)
      await baseline.up(migrationArgs as never)

      const sitePaths = migrations[1]!
      await payload.db.collections.sites.updateOne(
        { _id: childSite.id },
        { $set: { parent: childSite.id } },
      )
      await expect(sitePaths.up(migrationArgs as never)).rejects.toThrow(
        'Cannot migrate cyclic site hierarchy.',
      )
      await payload.db.collections.sites.updateOne(
        { _id: childSite.id },
        { $set: { parent: site.id } },
      )
      await sitePaths.up(migrationArgs as never)
      await sitePaths.down(migrationArgs as never)
      await sitePaths.up(migrationArgs as never)

      const otterIndexes = migrations[2]!
      await otterIndexes.down(migrationArgs as never)
      await otterIndexes.up(migrationArgs as never)
      const reviewIndexes = migrations.find(
        ({ name }) => name === '20261019_120000_asset_vulnerability_reviews',
      )!
      await reviewIndexes.down(migrationArgs as never)
      await reviewIndexes.up(migrationArgs as never)
      const siteTypes = migrations.find(({ name }) => name === '20261018_120000_site_types')!
      await expect(siteTypes.down({} as never)).rejects.toThrow('not reversible')
    } finally {
      await payload.delete({ collection: 'assets', id: asset.id })
      await payload.delete({ collection: 'users', id: user.id })
      await payload.delete({ collection: 'sites', id: childSite.id })
      await payload.delete({ collection: 'sites', id: site.id })
    }
  })
})

describe('Otter protocol defaults migration', () => {
  it('disables only unset protocols and lets operators opt in after the upgrade', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Otter defaults ${randomUUID()}`, type: await siteTypeID(payload) },
    })
    const scanner = await payload.create({
      collection: 'otter-scanners',
      data: { name: 'Otter defaults', site: site.id },
    })
    const admin = await payload.create({
      collection: 'users',
      data: {
        email: `otter-migration-${randomUUID()}@example.test`,
        name: 'Otter migration admin',
        password: randomUUID(),
        role: (await ensureAdminRole(payload)).id,
      },
    })
    const profiles = payload.db.collections['otter-profiles'].collection
    const ObjectId = payload.db.connection.base.Types.ObjectId
    const targets = ['192.0.2.1']
    const legacy = await profiles.insertOne({
      configuration: { targets, noSnmp: true },
      name: 'Legacy configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const mixed = await profiles.insertOne({
      configuration: { targets, noIoLink: null, noCdp: false },
      name: 'Existing CDP choice',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicit = await profiles.insertOne({
      configuration: { targets, noIoLink: false, noCdp: true },
      name: 'Existing protocol choices',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const ids = [legacy.insertedId, mixed.insertedId, explicit.insertedId]
    try {
      await payload.db.migrate({ migrations: [otterProtocolDefaults] as never })
      for (const [index, expected] of [
        { targets, noSnmp: true, noIoLink: true, noCdp: true },
        { targets, noIoLink: true, noCdp: false },
        { targets, noIoLink: false, noCdp: true },
      ].entries()) {
        expect(
          await payload.findByID({
            collection: 'otter-profiles',
            id: String(ids[index]),
            depth: 0,
          }),
        ).toMatchObject({ configuration: expected })
      }
      const audit = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        where: {
          and: [
            { actorName: { equals: 'Versioned migration' } },
            { targetCollection: { equals: 'otter-profiles' } },
            { site: { equals: site.id } },
          ],
        },
      })
      expect(audit.totalDocs).toBe(2)
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          actorName: 'Versioned migration',
          documentID: String(legacy.insertedId),
          changes: { configuration: { before: {}, after: { noIoLink: true, noCdp: true } } },
        }),
      )

      await payload.update({
        collection: 'otter-profiles',
        id: String(legacy.insertedId),
        data: { configuration: { targets, noIoLink: false } },
        user: admin,
      })
      await payload.db.migrate({ migrations: [otterProtocolDefaults] as never })
      expect(await profiles.findOne({ _id: legacy.insertedId })).toMatchObject({
        configuration: { noIoLink: false, noCdp: true, noSnmp: true },
      })
      const fresh = await payload.create({
        collection: 'otter-profiles',
        data: {
          configuration: { targets },
          name: 'New configuration',
          scanner: scanner.id,
          site: site.id,
        },
        user: admin,
      })
      ids.push(new ObjectId(fresh.id))
      expect(fresh.configuration).toMatchObject({ noIoLink: false, noCdp: false })
    } finally {
      await profiles.deleteMany({ _id: { $in: ids } })
      await payload.delete({ collection: 'users', id: admin.id })
      await payload.delete({ collection: 'otter-scanners', id: scanner.id })
      await payload.delete({ collection: 'sites', id: site.id })
    }
  })
})

describe('Otter passive defaults migration', () => {
  it('disables only missing passive choices and audits the nested configuration field', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Otter passive migration ${randomUUID()}`, type: await siteTypeID(payload) },
    })
    const scanner = await payload.create({
      collection: 'otter-scanners',
      data: { name: 'Otter passive migration', site: site.id },
    })
    const profiles = payload.db.collections['otter-profiles'].collection
    const ObjectId = payload.db.connection.base.Types.ObjectId
    const legacy = await profiles.insertOne({
      configuration: { targets: ['192.0.2.1'], reportMinutes: 45 },
      name: 'Legacy passive configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitFalse = await profiles.insertOne({
      configuration: { passiveEnabled: false, reportMinutes: 30, targets: ['192.0.2.2'] },
      name: 'Explicitly disabled passive configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitTrue = await profiles.insertOne({
      configuration: { passiveEnabled: true, reportMinutes: 15, targets: ['192.0.2.3'] },
      name: 'Explicitly enabled passive configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitNull = await profiles.insertOne({
      configuration: { passiveEnabled: null, reportMinutes: 10, targets: ['192.0.2.4'] },
      name: 'Unset passive configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const ids = [
      legacy.insertedId,
      explicitFalse.insertedId,
      explicitTrue.insertedId,
      explicitNull.insertedId,
    ]

    try {
      await otterPassiveDefaults.up({
        payload,
        req: await createLocalReq({}, payload),
        session: undefined,
      } as never)

      expect(await profiles.findOne({ _id: legacy.insertedId })).toMatchObject({
        configuration: { passiveEnabled: false, reportMinutes: 45, targets: ['192.0.2.1'] },
      })
      expect(await profiles.findOne({ _id: explicitFalse.insertedId })).toMatchObject({
        configuration: { passiveEnabled: false, reportMinutes: 30 },
      })
      expect(await profiles.findOne({ _id: explicitTrue.insertedId })).toMatchObject({
        configuration: { passiveEnabled: true, reportMinutes: 15 },
      })
      expect(await profiles.findOne({ _id: explicitNull.insertedId })).toMatchObject({
        configuration: { passiveEnabled: false, reportMinutes: 10 },
      })
      const audit = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        where: {
          and: [{ targetCollection: { equals: 'otter-profiles' } }, { site: { equals: site.id } }],
        },
      })
      expect(audit.totalDocs).toBe(2)
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          actorName: 'Versioned migration',
          documentID: String(legacy.insertedId),
          changes: { configuration: { before: {}, after: { passiveEnabled: false } } },
        }),
      )
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          documentID: String(explicitNull.insertedId),
          changes: {
            configuration: {
              before: { passiveEnabled: null },
              after: { passiveEnabled: false },
            },
          },
        }),
      )
    } finally {
      await profiles.deleteMany({ _id: { $in: ids } })
      await payload.delete({ collection: 'otter-scanners', id: scanner.id })
      await payload.delete({ collection: 'sites', id: site.id })
    }
  })
})

describe('Otter Modbus TCP defaults migration', () => {
  it('disables only missing Modbus TCP choices and audits the nested configuration field', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Otter Modbus migration ${randomUUID()}`, type: await siteTypeID(payload) },
    })
    const scanner = await payload.create({
      collection: 'otter-scanners',
      data: { name: `Otter Modbus scanner ${randomUUID()}`, site: site.id },
    })
    const admin = await payload.create({
      collection: 'users',
      data: {
        email: `otter-modbus-migration-${randomUUID()}@example.test`,
        name: 'Otter Modbus migration admin',
        password: randomUUID(),
        role: (await ensureAdminRole(payload)).id,
      },
    })
    const profiles = payload.db.collections['otter-profiles'].collection
    const ObjectId = payload.db.connection.base.Types.ObjectId
    const targets = ['192.0.2.1']
    const legacy = await profiles.insertOne({
      configuration: { targets, noSnmp: true },
      name: 'Legacy Modbus configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitNull = await profiles.insertOne({
      configuration: { targets, noModbusTcp: null },
      name: 'Null Modbus configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitFalse = await profiles.insertOne({
      configuration: { targets, noModbusTcp: false },
      name: 'Enabled Modbus configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const existingRun = await payload.create({
      collection: 'otter-runs',
      data: {
        configSnapshot: { name: 'Legacy snapshot', targets },
        name: 'Existing run before Modbus migration',
        scanner: scanner.id,
        site: site.id,
        status: 'completed',
      },
      overrideAccess: true,
    })
    const freshProfile = await payload.create({
      collection: 'otter-profiles',
      data: {
        configuration: { targets },
        name: 'Fresh Modbus profile',
        scanner: scanner.id,
        site: site.id,
      },
      overrideAccess: true,
      user: admin,
    })
    expect(freshProfile.configuration).toMatchObject({ noModbusTcp: false })
    const ids = [legacy.insertedId, explicitNull.insertedId, explicitFalse.insertedId]
    try {
      await payload.db.migrate({ migrations: [otterModbusDefaults] as never })
      for (const [index, expected] of [
        { targets, noSnmp: true, noModbusTcp: true },
        { targets, noModbusTcp: true },
        { targets, noModbusTcp: false },
      ].entries()) {
        expect(
          await payload.findByID({
            collection: 'otter-profiles',
            id: String(ids[index]),
            depth: 0,
          }),
        ).toMatchObject({ configuration: expected })
      }
      expect(
        (
          await payload.findByID({
            collection: 'otter-runs',
            id: existingRun.id,
            depth: 0,
          })
        ).configSnapshot,
      ).toEqual({ name: 'Legacy snapshot', targets })

      await payload.update({
        collection: 'otter-profiles',
        data: { configuration: { targets, noSnmp: true, noModbusTcp: false } },
        id: String(legacy.insertedId),
        overrideAccess: true,
        user: admin,
      })
      await otterModbusDefaults.up({
        payload,
        req: await createLocalReq({}, payload),
        session: undefined,
      } as never)
      expect(
        await payload.findByID({
          collection: 'otter-profiles',
          id: String(legacy.insertedId),
          depth: 0,
        }),
      ).toMatchObject({ configuration: { targets, noSnmp: true, noModbusTcp: false } })

      const audit = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        where: {
          and: [
            { actorName: { equals: 'Versioned migration' } },
            { targetCollection: { equals: 'otter-profiles' } },
            { site: { equals: site.id } },
          ],
        },
      })
      expect(audit.totalDocs).toBe(2)
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          actorName: 'Versioned migration',
          documentID: String(legacy.insertedId),
          changes: { configuration: { before: {}, after: { noModbusTcp: true } } },
        }),
      )
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          documentID: String(explicitNull.insertedId),
          changes: {
            configuration: {
              before: { noModbusTcp: null },
              after: { noModbusTcp: true },
            },
          },
        }),
      )
      await expect(
        otterModbusDefaults.down({
          payload,
          req: await createLocalReq({}, payload),
          session: undefined,
        } as never),
      ).rejects.toThrow(/not reversible/i)
    } finally {
      await payload.delete({ collection: 'otter-runs', id: existingRun.id })
      await payload.delete({ collection: 'otter-profiles', id: freshProfile.id })
      await profiles.deleteMany({ _id: { $in: ids } })
      await payload.delete({ collection: 'users', id: admin.id })
      await payload.delete({ collection: 'otter-scanners', id: scanner.id })
      await payload.delete({ collection: 'sites', id: site.id })
    }
  })
})

describe('Otter MELSEC defaults migration', () => {
  it('backfills only unset profile MELSEC settings and leaves run snapshots unchanged', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Otter MELSEC migration ${randomUUID()}`, type: await siteTypeID(payload) },
    })
    const scanner = await payload.create({
      collection: 'otter-scanners',
      data: { name: `Otter MELSEC scanner ${randomUUID()}`, site: site.id },
    })
    const profiles = payload.db.collections['otter-profiles'].collection
    const ObjectId = payload.db.connection.base.Types.ObjectId
    const targets = ['192.0.2.1']
    const legacy = await profiles.insertOne({
      configuration: { targets },
      name: 'Legacy MELSEC configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitEmpty = await profiles.insertOne({
      configuration: { targets, melsecEndpoints: [] },
      name: 'Disabled MELSEC configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitSweep = await profiles.insertOne({
      configuration: { targets, melsec: true },
      name: 'Bulk MELSEC configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitDisabled = await profiles.insertOne({
      configuration: { targets, melsec: false },
      name: 'Explicitly disabled MELSEC configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitEndpoints = await profiles.insertOne({
      configuration: { targets, melsecEndpoints: ['tcp://192.0.2.1:5007'] },
      name: 'Enabled MELSEC configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const existingRun = await payload.create({
      collection: 'otter-runs',
      data: {
        configSnapshot: { name: 'Legacy run snapshot', targets },
        name: 'Existing run before MELSEC migration',
        scanner: scanner.id,
        site: site.id,
        status: 'completed',
      },
      overrideAccess: true,
    })
    const ids = [
      legacy.insertedId,
      explicitEmpty.insertedId,
      explicitSweep.insertedId,
      explicitDisabled.insertedId,
      explicitEndpoints.insertedId,
    ]
    try {
      await payload.db.migrate({ migrations: [otterMelsecDefaults] as never })
      const rawProfiles = await Promise.all(ids.map((id) => profiles.findOne({ _id: id })))
      expect(
        rawProfiles.map((doc) => {
          const configuration = doc?.configuration as Record<string, unknown>
          return [configuration.melsec, configuration.noMelsec, configuration.melsecEndpoints]
        }),
      ).toEqual([
        [undefined, true, []],
        [undefined, true, []],
        [true, undefined, []],
        [undefined, true, []],
        [false, undefined, ['tcp://192.0.2.1:5007']],
      ])
      expect(
        (
          await payload.findByID({
            collection: 'otter-runs',
            id: existingRun.id,
            depth: 0,
          })
        ).configSnapshot,
      ).toEqual({ name: 'Legacy run snapshot', targets })

      await otterMelsecDefaults.up({
        payload,
        req: await createLocalReq({}, payload),
        session: undefined,
      } as never)

      const audit = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        where: {
          and: [
            { actorName: { equals: 'Versioned migration' } },
            { targetCollection: { equals: 'otter-profiles' } },
            { site: { equals: site.id } },
          ],
        },
      })
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          documentID: String(legacy.insertedId),
          changes: {
            configuration: { before: {}, after: { melsecEndpoints: [], noMelsec: true } },
          },
        }),
      )
      expect(audit.totalDocs).toBe(5)
      await expect(
        otterMelsecDefaults.down({
          payload,
          req: await createLocalReq({}, payload),
          session: undefined,
        } as never),
      ).rejects.toThrow(/not reversible/i)
    } finally {
      await payload.delete({ collection: 'otter-runs', id: existingRun.id })
      await profiles.deleteMany({ _id: { $in: ids } })
      await payload.delete({ collection: 'otter-scanners', id: scanner.id })
      await payload.delete({ collection: 'sites', id: site.id })
    }
  })
})

describe('Otter self-report defaults migration', () => {
  it('sets unset Otter selfReport to false on existing configurations while preserving explicit choices', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: {
        name: `Otter self-report migration ${randomUUID()}`,
        type: await siteTypeID(payload),
      },
    })
    const scanner = await payload.create({
      collection: 'otter-scanners',
      data: { name: `Otter self-report scanner ${randomUUID()}`, site: site.id },
    })
    const admin = await payload.create({
      collection: 'users',
      data: {
        email: `otter-self-report-migration-${randomUUID()}@example.test`,
        name: 'Otter self-report migration admin',
        password: randomUUID(),
        role: (await ensureAdminRole(payload)).id,
      },
    })
    const profiles = payload.db.collections['otter-profiles'].collection
    const ObjectId = payload.db.connection.base.Types.ObjectId
    const targets = ['192.0.2.1']
    const legacy = await profiles.insertOne({
      configuration: { targets, noSnmp: true },
      name: 'Legacy self-report configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitNull = await profiles.insertOne({
      configuration: { targets, selfReport: null },
      name: 'Null self-report configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitTrue = await profiles.insertOne({
      configuration: { targets, selfReport: true },
      name: 'Enabled self-report configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const existingRun = await payload.create({
      collection: 'otter-runs',
      data: {
        configSnapshot: { name: 'Legacy snapshot', targets },
        name: 'Existing run before self-report migration',
        scanner: scanner.id,
        site: site.id,
        status: 'completed',
      },
      overrideAccess: true,
    })
    const freshProfile = await payload.create({
      collection: 'otter-profiles',
      data: {
        configuration: { targets },
        name: 'Fresh self-report profile',
        scanner: scanner.id,
        site: site.id,
      },
      overrideAccess: true,
      user: admin,
    })
    expect(freshProfile.configuration).toMatchObject({ selfReport: false })
    const ids = [legacy.insertedId, explicitNull.insertedId, explicitTrue.insertedId]
    try {
      await payload.db.migrate({ migrations: [otterSelfReportDefaults] as never })
      for (const [index, expected] of [
        { targets, noSnmp: true, selfReport: false },
        { targets, selfReport: false },
        { targets, selfReport: true },
      ].entries()) {
        expect(
          await payload.findByID({
            collection: 'otter-profiles',
            id: String(ids[index]),
            depth: 0,
          }),
        ).toMatchObject({ configuration: expected })
      }
      expect(
        (
          await payload.findByID({
            collection: 'otter-runs',
            id: existingRun.id,
            depth: 0,
          })
        ).configSnapshot,
      ).toEqual({ name: 'Legacy snapshot', targets })

      await payload.update({
        collection: 'otter-profiles',
        data: { configuration: { targets, noSnmp: true, selfReport: true } },
        id: String(legacy.insertedId),
        overrideAccess: true,
        user: admin,
      })
      await otterSelfReportDefaults.up({
        payload,
        req: await createLocalReq({}, payload),
        session: undefined,
      } as never)
      expect(
        await payload.findByID({
          collection: 'otter-profiles',
          id: String(legacy.insertedId),
          depth: 0,
        }),
      ).toMatchObject({ configuration: { targets, noSnmp: true, selfReport: true } })

      const audit = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        where: {
          and: [
            { actorName: { equals: 'Versioned migration' } },
            { targetCollection: { equals: 'otter-profiles' } },
            { site: { equals: site.id } },
          ],
        },
      })
      expect(audit.totalDocs).toBe(2)
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          actorName: 'Versioned migration',
          documentID: String(legacy.insertedId),
          changes: { configuration: { before: {}, after: { selfReport: false } } },
        }),
      )
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          documentID: String(explicitNull.insertedId),
          changes: {
            configuration: {
              before: { selfReport: null },
              after: { selfReport: false },
            },
          },
        }),
      )
      await expect(
        otterSelfReportDefaults.down({
          payload,
          req: await createLocalReq({}, payload),
          session: undefined,
        } as never),
      ).rejects.toThrow(/not reversible/i)
    } finally {
      await payload.delete({ collection: 'otter-runs', id: existingRun.id })
      await payload.delete({ collection: 'otter-profiles', id: freshProfile.id })
      await profiles.deleteMany({ _id: { $in: ids } })
      await payload.delete({ collection: 'users', id: admin.id })
      await payload.delete({ collection: 'otter-scanners', id: scanner.id })
      await payload.delete({ collection: 'sites', id: site.id })
    }
  })
})

describe('Otter Micro-Otter defaults migration', () => {
  it('sets unset Otter microOtter to false on existing configurations while preserving explicit choices', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: {
        name: `Otter micro-otter migration ${randomUUID()}`,
        type: await siteTypeID(payload),
      },
    })
    const scanner = await payload.create({
      collection: 'otter-scanners',
      data: { name: `Otter micro-otter scanner ${randomUUID()}`, site: site.id },
    })
    const admin = await payload.create({
      collection: 'users',
      data: {
        email: `otter-micro-otter-migration-${randomUUID()}@example.test`,
        name: 'Otter micro-otter migration admin',
        password: randomUUID(),
        role: (await ensureAdminRole(payload)).id,
      },
    })
    const profiles = payload.db.collections['otter-profiles'].collection
    const ObjectId = payload.db.connection.base.Types.ObjectId
    const targets = ['192.0.2.1']
    const pin = 'a'.repeat(64)
    const legacy = await profiles.insertOne({
      configuration: { targets, noSnmp: true },
      name: 'Legacy micro-otter configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitNull = await profiles.insertOne({
      configuration: { targets, microOtter: null },
      name: 'Null micro-otter configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitTrue = await profiles.insertOne({
      configuration: {
        targets,
        microOtter: true,
        microOtterPinnedFingerprints: { '*': pin },
      },
      name: 'Enabled micro-otter configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const existingRun = await payload.create({
      collection: 'otter-runs',
      data: {
        configSnapshot: { name: 'Legacy snapshot', targets },
        name: 'Existing run before micro-otter migration',
        scanner: scanner.id,
        site: site.id,
        status: 'completed',
      },
      overrideAccess: true,
    })
    const freshProfile = await payload.create({
      collection: 'otter-profiles',
      data: {
        configuration: { targets },
        name: 'Fresh micro-otter profile',
        scanner: scanner.id,
        site: site.id,
      },
      overrideAccess: true,
      user: admin,
    })
    expect(freshProfile.configuration).toMatchObject({ microOtter: false })
    const ids = [legacy.insertedId, explicitNull.insertedId, explicitTrue.insertedId]
    try {
      await payload.db.migrate({ migrations: [otterMicroOtterDefaults] as never })
      for (const [index, expected] of [
        { targets, noSnmp: true, microOtter: false },
        { targets, microOtter: false },
        { targets, microOtter: true, microOtterPinnedFingerprints: { '*': pin } },
      ].entries()) {
        expect(
          await payload.findByID({
            collection: 'otter-profiles',
            id: String(ids[index]),
            depth: 0,
          }),
        ).toMatchObject({ configuration: expected })
      }
      expect(
        (
          await payload.findByID({
            collection: 'otter-runs',
            id: existingRun.id,
            depth: 0,
          })
        ).configSnapshot,
      ).toEqual({ name: 'Legacy snapshot', targets })

      const audit = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        where: {
          and: [
            { actorName: { equals: 'Versioned migration' } },
            { targetCollection: { equals: 'otter-profiles' } },
            { site: { equals: site.id } },
          ],
        },
      })
      expect(audit.totalDocs).toBe(2)
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          actorName: 'Versioned migration',
          documentID: String(legacy.insertedId),
          changes: { configuration: { before: {}, after: { microOtter: false } } },
        }),
      )
      await expect(
        otterMicroOtterDefaults.down({
          payload,
          req: await createLocalReq({}, payload),
          session: undefined,
        } as never),
      ).rejects.toThrow(/not reversible/i)
    } finally {
      await payload.delete({ collection: 'otter-runs', id: existingRun.id })
      await payload.delete({ collection: 'otter-profiles', id: freshProfile.id })
      await profiles.deleteMany({ _id: { $in: ids } })
      await payload.delete({ collection: 'users', id: admin.id })
      await payload.delete({ collection: 'otter-scanners', id: scanner.id })
      await payload.delete({ collection: 'sites', id: site.id })
    }
  })

  it('backfills unset Otter DPWS defaults to disabled without altering explicit settings or snapshots', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Otter DPWS migration ${randomUUID()}`, type: await siteTypeID(payload) },
      overrideAccess: true,
    })
    const scanner = await payload.create({
      collection: 'otter-scanners',
      context: { otterScannerUpdate: true },
      data: { name: 'Otter DPWS migration scanner', site: site.id },
      overrideAccess: true,
    })
    const admin = await payload.create({
      collection: 'users',
      data: {
        email: `otter-dpws-migration-${randomUUID()}@example.test`,
        name: 'Otter DPWS migration admin',
        password: randomUUID(),
        role: (await ensureAdminRole(payload)).id,
      },
    })
    const profiles = payload.db.collections['otter-profiles'].collection
    const ObjectId = payload.db.connection.base.Types.ObjectId
    const targets = ['192.0.2.1']
    const legacy = await profiles.insertOne({
      configuration: { targets, noSnmp: true },
      name: 'Legacy DPWS configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitNull = await profiles.insertOne({
      configuration: { targets, noDpws: null },
      name: 'Null DPWS configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitFalse = await profiles.insertOne({
      configuration: { targets, noDpws: false },
      name: 'Enabled DPWS configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const existingRun = await payload.create({
      collection: 'otter-runs',
      data: {
        configSnapshot: { name: 'Legacy snapshot', targets },
        name: 'Existing run before DPWS migration',
        scanner: scanner.id,
        site: site.id,
        status: 'completed',
      },
      overrideAccess: true,
    })
    const freshProfile = await payload.create({
      collection: 'otter-profiles',
      data: {
        configuration: { targets },
        name: 'Fresh DPWS profile',
        scanner: scanner.id,
        site: site.id,
      },
      overrideAccess: true,
      user: admin,
    })
    expect(freshProfile.configuration).toMatchObject({ noDpws: false })
    const ids = [legacy.insertedId, explicitNull.insertedId, explicitFalse.insertedId]
    try {
      await payload.db.migrate({ migrations: [otterDpwsDefaults] as never })
      for (const [index, expected] of [
        { targets, noSnmp: true, noDpws: true },
        { targets, noDpws: true },
        { targets, noDpws: false },
      ].entries()) {
        expect(
          await payload.findByID({
            collection: 'otter-profiles',
            id: String(ids[index]),
            depth: 0,
          }),
        ).toMatchObject({ configuration: expected })
      }
      expect(
        (
          await payload.findByID({
            collection: 'otter-runs',
            id: existingRun.id,
            depth: 0,
          })
        ).configSnapshot,
      ).toEqual({ name: 'Legacy snapshot', targets })

      const audit = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        where: {
          and: [
            { actorName: { equals: 'Versioned migration' } },
            { targetCollection: { equals: 'otter-profiles' } },
            { site: { equals: site.id } },
          ],
        },
      })
      expect(audit.totalDocs).toBe(2)
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          actorName: 'Versioned migration',
          documentID: String(legacy.insertedId),
          changes: { configuration: { before: {}, after: { noDpws: true } } },
        }),
      )
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          documentID: String(explicitNull.insertedId),
          changes: {
            configuration: {
              before: { noDpws: null },
              after: { noDpws: true },
            },
          },
        }),
      )
      await expect(
        otterDpwsDefaults.down({
          payload,
          req: await createLocalReq({}, payload),
          session: undefined,
        } as never),
      ).rejects.toThrow(/not reversible/i)
    } finally {
      await payload.delete({ collection: 'otter-runs', id: existingRun.id })
      await payload.delete({ collection: 'otter-profiles', id: freshProfile.id })
      await profiles.deleteMany({ _id: { $in: ids } })
      await payload.delete({ collection: 'users', id: admin.id })
      await payload.delete({ collection: 'otter-scanners', id: scanner.id })
      await payload.delete({ collection: 'sites', id: site.id })
    }
  })

  it('backfills unset Otter mDNS defaults to disabled without altering explicit settings or snapshots', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Otter mDNS migration ${randomUUID()}`, type: await siteTypeID(payload) },
      overrideAccess: true,
    })
    const scanner = await payload.create({
      collection: 'otter-scanners',
      context: { otterScannerUpdate: true },
      data: { name: 'Otter mDNS migration scanner', site: site.id },
      overrideAccess: true,
    })
    const admin = await payload.create({
      collection: 'users',
      data: {
        email: `otter-mdns-migration-${randomUUID()}@example.test`,
        name: 'Otter mDNS migration admin',
        password: randomUUID(),
        role: (await ensureAdminRole(payload)).id,
      },
    })
    const profiles = payload.db.collections['otter-profiles'].collection
    const ObjectId = payload.db.connection.base.Types.ObjectId
    const targets = ['192.0.2.1']
    const legacy = await profiles.insertOne({
      configuration: { targets, noSnmp: true },
      name: 'Legacy mDNS configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitNull = await profiles.insertOne({
      configuration: { targets, noMdns: null },
      name: 'Null mDNS configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitFalse = await profiles.insertOne({
      configuration: { targets, noMdns: false },
      name: 'Enabled mDNS configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const existingRun = await payload.create({
      collection: 'otter-runs',
      data: {
        configSnapshot: { name: 'Legacy snapshot', targets },
        name: 'Existing run before mDNS migration',
        scanner: scanner.id,
        site: site.id,
        status: 'completed',
      },
      overrideAccess: true,
    })
    const freshProfile = await payload.create({
      collection: 'otter-profiles',
      data: {
        configuration: { targets },
        name: 'Fresh mDNS profile',
        scanner: scanner.id,
        site: site.id,
      },
      overrideAccess: true,
      user: admin,
    })
    expect(freshProfile.configuration).toMatchObject({ noMdns: false })
    const ids = [legacy.insertedId, explicitNull.insertedId, explicitFalse.insertedId]
    try {
      await payload.db.migrate({ migrations: [otterMdnsDefaults] as never })
      for (const [index, expected] of [
        { targets, noSnmp: true, noMdns: true },
        { targets, noMdns: true },
        { targets, noMdns: false },
      ].entries()) {
        expect(
          await payload.findByID({
            collection: 'otter-profiles',
            id: String(ids[index]),
            depth: 0,
          }),
        ).toMatchObject({ configuration: expected })
      }
      expect(
        (
          await payload.findByID({
            collection: 'otter-runs',
            id: existingRun.id,
            depth: 0,
          })
        ).configSnapshot,
      ).toEqual({ name: 'Legacy snapshot', targets })

      const audit = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        where: {
          and: [
            { actorName: { equals: 'Versioned migration' } },
            { targetCollection: { equals: 'otter-profiles' } },
            { site: { equals: site.id } },
          ],
        },
      })
      expect(audit.totalDocs).toBe(2)
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          actorName: 'Versioned migration',
          documentID: String(legacy.insertedId),
          changes: { configuration: { before: {}, after: { noMdns: true } } },
        }),
      )
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          documentID: String(explicitNull.insertedId),
          changes: {
            configuration: {
              before: { noMdns: null },
              after: { noMdns: true },
            },
          },
        }),
      )
      await expect(
        otterMdnsDefaults.down({
          payload,
          req: await createLocalReq({}, payload),
          session: undefined,
        } as never),
      ).rejects.toThrow(/not reversible/i)
    } finally {
      await payload.delete({ collection: 'otter-runs', id: existingRun.id })
      await payload.delete({ collection: 'otter-profiles', id: freshProfile.id })
      await profiles.deleteMany({ _id: { $in: ids } })
      await payload.delete({ collection: 'users', id: admin.id })
      await payload.delete({ collection: 'otter-scanners', id: scanner.id })
      await payload.delete({ collection: 'sites', id: site.id })
    }
  })
})

describe('Otter MELSEC single-toggle migration', () => {
  it('removes legacy configuration.melsec while preserving disabled state and leaving runs untouched', async () => {
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Otter MELSEC toggle ${randomUUID()}`, type: await siteTypeID(payload) },
    })
    const scanner = await payload.create({
      collection: 'otter-scanners',
      data: { name: `Otter MELSEC toggle scanner ${randomUUID()}`, site: site.id },
    })
    const profiles = payload.db.collections['otter-profiles'].collection
    const ObjectId = payload.db.connection.base.Types.ObjectId
    const targets = ['192.0.2.1']

    const oldDefaultDisabled = await profiles.insertOne({
      configuration: { targets, melsec: false, noMelsec: false, melsecEndpoints: [] },
      name: 'Old default disabled MELSEC configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitEnabled = await profiles.insertOne({
      configuration: { targets, melsec: true, noMelsec: false, melsecEndpoints: [] },
      name: 'Explicitly enabled MELSEC configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const conflictingBoth = await profiles.insertOne({
      configuration: {
        targets,
        melsec: true,
        noMelsec: true,
        melsecEndpoints: ['tcp://192.0.2.1:5007'],
      },
      name: 'Conflicting MELSEC configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const explicitEndpointsOnly = await profiles.insertOne({
      configuration: {
        targets,
        melsec: false,
        noMelsec: false,
        melsecEndpoints: ['tcp://192.0.2.1:5007'],
      },
      name: 'Explicit endpoints MELSEC configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const alreadyClean = await profiles.insertOne({
      configuration: { targets, noMelsec: false, melsecEndpoints: [] },
      name: 'Already clean MELSEC configuration',
      scanner: new ObjectId(scanner.id),
      site: new ObjectId(site.id),
    })
    const existingRun = await payload.create({
      collection: 'otter-runs',
      data: {
        configSnapshot: { name: 'Existing MELSEC run', targets, melsec: true },
        name: 'Existing run before MELSEC single-toggle migration',
        scanner: scanner.id,
        site: site.id,
        status: 'completed',
      },
      overrideAccess: true,
    })
    const ids = [
      oldDefaultDisabled.insertedId,
      explicitEnabled.insertedId,
      conflictingBoth.insertedId,
      explicitEndpointsOnly.insertedId,
      alreadyClean.insertedId,
    ]
    try {
      await payload.db.migrate({ migrations: [otterMelsecSingleToggle] as never })
      const rawProfiles = await Promise.all(ids.map((id) => profiles.findOne({ _id: id })))
      expect(
        rawProfiles.map((doc) => {
          const configuration = doc?.configuration as Record<string, unknown>
          return [
            Object.hasOwn(configuration, 'melsec'),
            configuration.noMelsec,
            configuration.melsecEndpoints,
          ]
        }),
      ).toEqual([
        [false, true, []],
        [false, false, []],
        [false, true, ['tcp://192.0.2.1:5007']],
        [false, false, ['tcp://192.0.2.1:5007']],
        [false, false, []],
      ])
      expect(
        (
          await payload.findByID({
            collection: 'otter-runs',
            id: existingRun.id,
            depth: 0,
          })
        ).configSnapshot,
      ).toEqual({ name: 'Existing MELSEC run', targets, melsec: true })

      await otterMelsecSingleToggle.up({
        payload,
        req: await createLocalReq({}, payload),
        session: undefined,
      } as never)

      const audit = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        where: {
          and: [
            { actorName: { equals: 'Versioned migration' } },
            { targetCollection: { equals: 'otter-profiles' } },
            { site: { equals: site.id } },
          ],
        },
      })
      expect(audit.totalDocs).toBe(4)
      expect(audit.docs).toContainEqual(
        expect.objectContaining({
          documentID: String(oldDefaultDisabled.insertedId),
          changes: {
            configuration: {
              before: { melsec: false, melsecEndpoints: [], noMelsec: false },
              after: { melsecEndpoints: [], noMelsec: true },
            },
          },
        }),
      )
      await expect(
        otterMelsecSingleToggle.down({
          payload,
          req: await createLocalReq({}, payload),
          session: undefined,
        } as never),
      ).rejects.toThrow(/not reversible/i)
    } finally {
      await payload.delete({ collection: 'otter-runs', id: existingRun.id })
      await profiles.deleteMany({ _id: { $in: ids } })
      await payload.delete({ collection: 'otter-scanners', id: scanner.id })
      await payload.delete({ collection: 'sites', id: site.id })
    }
  })
})
