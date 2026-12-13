import config from '@/payload.config'
import { getPayload } from 'payload'
import { randomUUID } from 'node:crypto'
import { expect, it } from 'vitest'
import { ensureAdminRole } from '../../src/collections/UserRoles'
import { parseOTserverOtter } from '../../src/importers/otserverOtter'
import { assertOtterEvidenceFits } from '../../src/importers/otterScanSize'
import limits from '../../otserver-otter/contracts/scan-size-limits.json'
import { siteTypeID } from '../siteType'

const observedAt = '2026-12-01T10:00:00Z'

const inventoryObservation = (bytes: number) => ({
  source: 'micro-otter',
  observedAt,
  fields: {},
  raw: {
    microOtterInventory: {
      schema: 'micro-otter.inventory',
      schema_version: 1,
      agent: { version: 'test', id: randomUUID() },
      custom: { evidence: 'x'.repeat(bytes) },
    },
  },
  warnings: [],
})

const scan = (unresolved: unknown[]) => ({
  format: 'otserver-scan',
  schemaVersion: 2,
  scanner: { name: 'Otter', version: 'test' },
  scan: {
    id: randomUUID(),
    startedAt: observedAt,
    finishedAt: observedAt,
    interface: { id: 'test', name: 'test' },
    targets: ['192.0.2.0/24'],
    partial: true,
  },
  devices: [],
  links: [],
  unresolved,
  warnings: [],
  errors: [],
})

it('retains 500 host inventories in parsed evidence and reports a partial scan', () => {
  const observations = Array.from({ length: 500 }, () => inventoryObservation(32 * 1024))
  const parsed = parseOTserverOtter(JSON.stringify(scan(observations)))
  expect(parsed.unresolved).toEqual(observations)
  expect(parsed.warnings).toContain('Otter reported a partial scan.')
  expect(() =>
    parseOTserverOtter(JSON.stringify(scan([inventoryObservation(limits.hostInventoryBytes)]))),
  ).toThrow(/per-host inventory limit/)
  expect(() => assertOtterEvidenceFits({ numbers: Array(1_000_000).fill(0) }, 'raw')).toThrow(
    /evidence storage limit/,
  )
})

const resolvedScan = (reportedValue: unknown, rawEvidence?: string) => {
  const macAddress = '02:00:00:00:00:01'
  const ipAddress = '192.0.2.10'
  const observation = inventoryObservation(0)
  const input = scan([])
  return {
    ...input,
    scan: { ...input.scan, interface: { id: 'eth0', name: 'eth0', macAddress } },
    devices: [
      {
        macAddress,
        macAddresses: [macAddress],
        ipAddresses: [ipAddress],
        interfaces: [],
        ports: [],
        observations: [
          {
            ...observation,
            source: 'self-report',
            macAddress,
            ipAddress,
            fields: { producerMetadata: reportedValue },
            raw: {
              evidence: rawEvidence,
              microOtterInventory: {
                ...observation.raw.microOtterInventory,
                status: { network: 'ok' },
                network: {
                  interfaces: [
                    { name: 'eth0', mac: macAddress, addresses: [{ ip: ipAddress, prefix: 24 }] },
                  ],
                },
              },
            },
          },
        ],
      },
    ],
  }
}

it('counts transferred report fields towards the resolved observation BSON size', () => {
  const input = resolvedScan('x'.repeat(10 * 1024 * 1024), 'y'.repeat(7 * 1024 * 1024))
  expect(() => parseOTserverOtter(JSON.stringify(input))).toThrow(
    /devices\[0\]\.observations\[0\] exceeds the \d+-byte evidence storage limit/,
  )
})

it('checks nesting after moving reported fields into raw evidence', () => {
  const nested = (depth: number) => {
    let value: unknown = 'reported'
    for (let level = 0; level < depth; level++) value = { value }
    return value
  }
  const acceptedValue = nested(limits.evidenceDepth - 3)
  const [asset] = parseOTserverOtter(JSON.stringify(resolvedScan(acceptedValue))).assets
  expect(asset.observations?.[0].raw).toMatchObject({
    microOtterReportedFields: { producerMetadata: acceptedValue },
  })

  const input = resolvedScan(nested(limits.evidenceDepth - 2))
  expect(() => parseOTserverOtter(JSON.stringify(input))).toThrow(
    /devices\[0\]\.observations\[0\] exceeds the evidence storage nesting limit/,
  )
})

it('budgets the audited unresolved context before a scan starts writing', () => {
  const observation = {
    ...inventoryObservation(0),
    acquisition: Array<{ userTokenTypes: null }>(300_000).fill({ userTokenTypes: null }),
  }
  expect(() => parseOTserverOtter(JSON.stringify(scan([observation])))).toThrow(
    /unresolved\[0\] audit snapshot exceeds/,
  )
})

const inventoryImportFixture = async () => {
  const payload = await getPayload({ config })
  const user = await payload.create({
    collection: 'users',
    data: {
      email: `inventory-size-${randomUUID()}@example.test`,
      name: 'Inventory size test',
      password: randomUUID(),
      role: (await ensureAdminRole(payload)).id,
    },
  })
  const site = await payload.create({
    collection: 'sites',
    data: { name: `Inventory size ${randomUUID()}`, type: await siteTypeID(payload) },
    overrideAccess: false,
    user,
  })
  return { payload, site, user }
}

it('records an import failure before an expanded audit snapshot can roll back observation writes', async () => {
  const { payload, site, user } = await inventoryImportFixture()
  const reports = Array<{ userTokenTypes: null }>(400_000).fill({ userTokenTypes: null })
  const upload = (value: unknown) => {
    const data = Buffer.from(JSON.stringify(resolvedScan(value)))
    return payload.create({
      collection: 'asset-imports',
      data: { site: site.id, source: 'otserver-otter', sourceVersion: 'test', status: 'pending' },
      file: { data, mimetype: 'text/plain', name: 'scan.json', size: data.length },
      overrideAccess: false,
      user,
    })
  }
  const failed = await upload(reports)
  expect(failed).toMatchObject({
    status: 'failed',
    createdAssets: 0,
    error: expect.stringMatching(/devices\[0\]\.observations\[0\] audit snapshot exceeds/),
  })
  expect(
    await payload.count({ collection: 'assets', where: { site: { equals: site.id } } }),
  ).toEqual({
    totalDocs: 0,
  })

  const accepted = await upload([{ userTokenTypes: null }])
  expect(accepted).toMatchObject({ status: 'completed', createdAssets: 1, skippedAssets: 0 })
  const {
    docs: [stored],
  } = await payload.find({
    collection: 'asset-observations',
    where: { import: { equals: accepted.id } },
  })
  expect(stored.raw).toMatchObject({
    microOtterReportedFields: { producerMetadata: [{ userTokenTypes: null }] },
  })
  const {
    docs: [audit],
  } = await payload.find({
    collection: 'audit-logs',
    where: {
      targetCollection: { equals: 'asset-observations' },
      documentID: { equals: stored.id },
    },
  })
  expect(audit.changes).toMatchObject({
    raw: {
      after: { microOtterReportedFields: { producerMetadata: [{ userTokenTypes: '[REDACTED]' }] } },
    },
  })
})

it('retains unresolved inventories that cannot fit on one import document', async () => {
  const { payload, site, user } = await inventoryImportFixture()
  const observations = Array.from({ length: 5 }, () => inventoryObservation(4 * 1024 * 1024))
  const data = Buffer.from(JSON.stringify(scan(observations)))
  const imported = await payload.create({
    collection: 'asset-imports',
    data: { site: site.id, source: 'otserver-otter', sourceVersion: 'test', status: 'pending' },
    file: { data, mimetype: 'text/plain', name: 'scan.json', size: data.length },
    overrideAccess: false,
    user,
  })
  expect(imported).toMatchObject({ status: 'completed', createdAssets: 0, skippedAssets: 5 })
  const references = imported.unresolved as { observationID: string }[]
  expect(references).toHaveLength(observations.length)
  for (const [index, reference] of references.entries()) {
    const stored = await payload.findByID({
      collection: 'asset-observations',
      id: reference.observationID,
      depth: 0,
      overrideAccess: false,
      user,
    })
    expect(stored.raw).toEqual(observations[index].raw)
    expect(stored.asset).toBeFalsy()
    expect(stored.import).toBe(imported.id)
    expect(stored.site).toBe(site.id)
  }

  const otherSite = await payload.create({
    collection: 'sites',
    data: { name: `Other site ${randomUUID()}`, type: await siteTypeID(payload) },
  })
  const role = await payload.create({
    collection: 'user-roles',
    data: {
      name: `Other site reader ${randomUUID()}`,
      permissions: [{ access: 'read', site: otherSite.id }],
    },
  })
  const reader = await payload.create({
    collection: 'users',
    data: {
      email: `inventory-reader-${randomUUID()}@example.test`,
      name: 'Other site reader',
      password: randomUUID(),
      role: role.id,
    },
  })
  const inaccessible = await payload.find({
    collection: 'asset-observations',
    where: { id: { in: references.map(({ observationID }) => observationID) } },
    overrideAccess: false,
    user: reader,
  })
  expect(inaccessible.docs).toHaveLength(0)
})
