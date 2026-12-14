import { randomUUID } from 'node:crypto'
import { expect, it } from 'vitest'
import { hostSectionFreshness } from '../../src/components/AssetView/HostInventory'
import {
  extractMicroOtterLastSuccess,
  type MicroOtterInventoryV1,
} from '../../src/importers/microOtter'
import { parseOTserverOtter } from '../../src/importers/otserverOtter'

const primary = '02:00:00:00:00:01'
const secondary = '02:00:00:00:00:02'
const target = '192.0.2.10'
const otherIP = '198.51.100.10'
const now = '2026-12-12T10:00:00Z'
const previous = '2026-12-11T10:00:00Z'

const inventory: MicroOtterInventoryV1 = {
  schema: 'micro-otter.inventory',
  schema_version: 1,
  agent: { id: randomUUID(), version: '0.1.0' },
  identity: { hostname: 'retained-name', manufacturer: 'Retained vendor' },
  hardware: { bios: { version: 'retained-bios' } },
  os: { name: 'Retained OS', version: '1' },
  security: { security_software: [{ name: 'Retained antivirus' }] },
  network: {
    default_gateways: ['198.51.100.1', '192.0.2.1'],
    interfaces: [
      { name: 'eth0', mac: primary, addresses: [{ ip: target, prefix: 24 }] },
      { name: 'eth1', mac: secondary, addresses: [{ ip: otherIP, prefix: 24 }] },
    ],
  },
}

const parse = (
  document: MicroOtterInventoryV1,
  source = 'micro-otter',
  options: { independentArp?: boolean; selectedMAC?: string } = {},
) =>
  parseOTserverOtter(
    JSON.stringify({
      format: 'otserver-scan',
      schemaVersion: 2,
      scanner: { name: 'OTserver Otter', version: '0.21.0' },
      scan: {
        id: randomUUID(),
        startedAt: now,
        finishedAt: now,
        targets: [target],
        interface: { id: 'eth0', name: 'eth0', macAddress: options.selectedMAC ?? primary },
      },
      devices: [
        {
          macAddress: primary,
          macAddresses: [primary, secondary],
          ipAddresses: [target, otherIP],
          interfaces: [
            {
              key: `${source}:eth0`,
              name: 'eth0',
              source,
              macAddress: primary,
              ipAddresses: [target, otherIP],
            },
            {
              key: `${source}:eth1`,
              name: 'eth1',
              source,
              macAddress: secondary,
              ipAddresses: [otherIP],
            },
          ],
          ports: [],
          observations: [
            {
              source,
              observedAt: now,
              macAddress: primary,
              ipAddress: target,
              fields: {
                name: 'retained-name',
                operatingSystem: 'Retained OS',
                operatingSystemVendor: 'Retained OS vendor',
                osAccuracy: 100,
                firmwareVersion: 'retained-bios',
                endpointProtection: 'Retained antivirus',
                ipAddress: target,
                gatewayAddress: '198.51.100.1',
              },
              raw: {
                microOtterInventory: document,
                microOtterLastSuccess: { network: previous, os: previous, security: 'invalid' },
              },
              warnings: [],
            },
            ...(options.independentArp
              ? [
                  {
                    source: 'arp',
                    observedAt: now,
                    macAddress: primary,
                    ipAddress: target,
                    fields: { name: 'ARP device' },
                    raw: {},
                    warnings: [],
                  },
                ]
              : []),
          ],
        },
      ],
      links: [],
      unresolved: [],
      warnings: [],
      errors: [],
    }),
  )

it('retains failed and stale report values as evidence without projecting fields or stale addresses', () => {
  const document = {
    ...inventory,
    status: {
      identity: 'error',
      hardware: 'unsupported',
      os: 'stale',
      network: 'stale',
      security: 'disabled',
    },
  } satisfies MicroOtterInventoryV1
  const result = parse(document, 'self-report')
  const [asset] = result.assets
  expect(asset.name).toBe(primary)
  expect(asset.ipAddress).toBeUndefined()
  expect(asset.endpoints).toEqual([
    { source: 'otserver-otter', macAddress: primary, addresses: [] },
  ])
  const [observation] = asset.observations!
  expect(observation.fields.operatingSystem).toBeUndefined()
  expect(observation.mergeFields).toEqual({
    macAddress: primary,
    protocols: ['self-report'],
    status: 'online',
  })
  expect(observation.interfaces).toEqual([])
  expect(observation.raw).toMatchObject({
    microOtterInventory: document,
    microOtterReportedFields: { operatingSystem: 'Retained OS' },
  })
  expect(extractMicroOtterLastSuccess(observation.raw)).toEqual({ network: previous, os: previous })
})

it('retains conflicting current self-report independently of valid ARP evidence', () => {
  const document = {
    ...inventory,
    network: {
      interfaces: [{ name: 'eth1', mac: secondary, addresses: [{ ip: otherIP, prefix: 24 }] }],
    },
    status: { network: 'ok' },
  } satisfies MicroOtterInventoryV1
  const result = parse(document, 'self-report', { independentArp: true })
  expect(result.unresolved).toEqual([
    expect.objectContaining({
      source: 'self-report',
      macAddress: primary,
      raw: expect.objectContaining({ microOtterInventory: document }),
    }),
  ])
  expect(result.assets).toHaveLength(1)
  expect(result.assets[0]).toMatchObject({
    name: 'ARP device',
    macAddress: primary,
    observations: [expect.objectContaining({ source: 'arp' })],
    endpoints: [{ macAddress: primary, addresses: [{ address: target }] }],
  })
})

it('leaves self-report without network evidence unresolved even when the scan adapter matches', () => {
  const document = { ...inventory }
  delete document.network
  const result = parse(document, 'self-report')
  expect(result.assets).toEqual([])
  expect(result.unresolved).toEqual([
    expect.objectContaining({
      source: 'self-report',
      raw: expect.objectContaining({ microOtterInventory: document }),
    }),
  ])
})

it('associates current self-report with its reported interface rather than the scan adapter', () => {
  const document = { ...inventory, status: { network: 'partial' } } satisfies MicroOtterInventoryV1
  const current = parse(document, 'self-report', { selectedMAC: secondary })
  expect(current.unresolved).toEqual([])
  expect(current.assets).toHaveLength(1)
  expect(current.assets[0]).toMatchObject({
    macAddress: primary,
    ipAddress: target,
    operatingSystem: 'Retained OS',
    endpoints: [
      { macAddress: primary, addresses: [{ address: target }] },
      { macAddress: secondary, addresses: [{ address: otherIP }] },
    ],
  })

  const stale = parse({ ...document, status: { network: 'stale' } }, 'self-report', {
    selectedMAC: secondary,
  })
  expect(stale.assets).toEqual([])
  expect(stale.unresolved).toHaveLength(1)
})

it('uses only actual interface address pairs and leaves ambiguous remote targets unresolved', () => {
  const [asset] = parse(inventory).assets
  expect(asset.ipAddress).toBe(target)
  expect(asset.gatewayAddress).toBe('192.0.2.1')
  expect(
    asset.endpoints?.map(({ macAddress, addresses }) => [
      macAddress,
      addresses.map(({ address }) => address),
    ]),
  ).toEqual([
    [primary, [target]],
    [secondary, [otherIP]],
  ])

  for (const network of [
    { interfaces: [{ mac: secondary, addresses: [{ ip: target, prefix: 24 }] }] },
    {
      interfaces: [
        { mac: primary, addresses: [{ ip: target, prefix: 24 }] },
        { mac: secondary, addresses: [{ ip: target, prefix: 24 }] },
      ],
    },
    { interfaces: [{ mac: primary, addresses: [{ ip: otherIP, prefix: 24 }] }] },
  ]) {
    const result = parse({ ...inventory, network })
    expect(result.assets).toEqual([])
    expect(result.unresolved).toHaveLength(1)
  }
})

it('labels retained sections and does not substitute the observation time for collection time', () => {
  const snapshot = {
    inventory: { ...inventory, status: { os: 'stale' } } satisfies MicroOtterInventoryV1,
    lastSuccess: { os: previous },
    observedAt: now,
    source: 'self-report',
  }
  expect(hostSectionFreshness(snapshot, 'os')).toContain(
    'Stale (retained values) · Last successful collection:',
  )
  expect(hostSectionFreshness(snapshot, 'network')).toBe('Collection status unknown')
})
