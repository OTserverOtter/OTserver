import { renderToStaticMarkup } from 'react-dom/server'
import { expect, it } from 'vitest'
import HostInventory, {
  HostHardwareSummary,
  HostSecuritySummary,
} from '../../src/components/AssetView/HostInventory'
import { formatDateTime } from '../../src/components/labels'
import {
  extractMicroOtterLastSuccess,
  mapMicroOtterInventoryFields,
  matchesMicroOtterTarget,
  microOtterEndpointEvidence,
  validateMicroOtterInventoryV1,
  type MicroOtterInventoryV1,
} from '../../src/importers/microOtter'
import { parseOTserverOtter } from '../../src/importers/otserverOtter'
import { assertOtterEvidenceFits } from '../../src/importers/otterScanSize'

const primary = '02:00:00:00:00:01'
const secondary = '02:00:00:00:00:02'
const target = '192.0.2.10'
const collectedAt = '2026-12-11T10:00:00Z'
const observedAt = '2026-12-12T10:00:00Z'
const source = 'micro-otter'
const inventory = {
  schema: 'micro-otter.inventory',
  schema_version: 1,
  agent: { id: '550e8400-e29b-41d4-a716-446655440000', version: '0.1.0' },
} satisfies MicroOtterInventoryV1

const scan = {
  id: '550e8400-e29b-41d4-a716-446655440001',
  startedAt: observedAt,
  finishedAt: observedAt,
  targets: [target],
  interface: { id: 'eth0', name: 'eth0', macAddress: primary },
}
const parse = (overrides: Record<string, unknown> = {}) =>
  parseOTserverOtter(
    JSON.stringify({
      format: 'otserver-scan',
      schemaVersion: 2,
      scanner: { name: 'OTserver Otter', version: '0.21.0' },
      scan,
      devices: [],
      links: [],
      unresolved: [],
      warnings: [],
      errors: [],
      ...overrides,
    }),
  )

const report = {
  source,
  observedAt,
  macAddress: primary,
  ipAddress: target,
  fields: {},
  raw: {
    microOtterInventory: {
      ...inventory,
      network: { interfaces: [{ mac: primary, addresses: [{ ip: target, prefix: 24 }] }] },
    },
  },
  warnings: [],
}
const device = {
  macAddress: primary,
  macAddresses: [primary],
  ipAddresses: [target],
  interfaces: [],
  ports: [],
  observations: [report],
}

it.each([
  ['missing installation ID', { agent: { version: '0.1.0' } }, /agent\.id must be a UUID/],
  [
    'address without IP',
    { network: { interfaces: [{ addresses: [{ prefix: 24 }] }] } },
    /network\.interfaces\[0\]\.addresses\[0\]\.ip must be a string/,
  ],
])('names the invalid schema field: %s', (_case, patch, error) => {
  expect(validateMicroOtterInventoryV1({ ...inventory, ...patch })).toEqual({
    valid: false,
    error: expect.stringMatching(error),
  })
})

it('projects only supplied descriptive values from partial collectors', () => {
  expect(
    mapMicroOtterInventoryFields({
      ...inventory,
      identity: { hostname: ' ', fqdn: ' ipc.example.test ', manufacturer: ' ' },
      os: { family: 'windows', name: 'Windows', architecture: 'x86_64' },
      security: { security_software: [{ name: '   ', enabled: true }, { enabled: false }] },
      status: { identity: 'partial', os: 'partial', security: 'partial' },
    }),
  ).toEqual({
    name: 'ipc.example.test',
    hostname: 'ipc.example.test',
    operatingSystem: 'Windows',
    operatingSystemVendor: 'Microsoft',
    osAccuracy: 100,
    status: 'online',
    description: 'Windows x86_64 host',
  })
  expect(
    mapMicroOtterInventoryFields({ ...inventory, identity: {}, os: { name: 'Linux' } }),
  ).toEqual({ operatingSystem: 'Linux', osAccuracy: 100, status: 'online' })
})

it('requires a current section and projects a legacy interface only when the MAC selects it', () => {
  const document = {
    ...inventory,
    network: { interfaces: [{ mac: secondary, addresses: [{ ip: target, prefix: 64 }] }] },
  }
  expect(validateMicroOtterInventoryV1(document).valid).toBe(true)
  expect(mapMicroOtterInventoryFields(document, { primaryMAC: secondary })).toEqual({
    ipAddress: target,
    status: 'online',
  })
  expect(mapMicroOtterInventoryFields(document, { primaryMAC: primary })).toEqual({
    status: 'online',
  })
  for (const network of [undefined, {}]) {
    const empty = { ...inventory, network }
    expect(mapMicroOtterInventoryFields(empty)).toEqual({ status: 'online' })
    expect(microOtterEndpointEvidence(empty, source)).toEqual([])
  }
  const pending = { ...document, status: { network: 'pending' } } satisfies MicroOtterInventoryV1
  expect(matchesMicroOtterTarget(pending, secondary, target)).toBe(false)
  expect(microOtterEndpointEvidence(pending, source)).toEqual([])
})

it('drops unusable MACs and duplicate IPv6 ownership while keeping a unique IPv6 address', () => {
  const document = {
    ...inventory,
    network: {
      interfaces: [
        {
          mac: primary,
          addresses: [
            { ip: 'fe80::a%eth0', prefix: 64 },
            { ip: '2001:db8::10', prefix: 64 },
            { ip: '0:0:0:0:0:0:0:1', prefix: 128 },
          ],
        },
        { mac: secondary, addresses: [{ ip: 'fe80:0:0:0:0:0:0:a%eth1', prefix: 64 }] },
        { mac: '01:00:5e:00:00:01', addresses: [{ ip: target, prefix: 24 }] },
        { mac: '00:00:00:00:00:00' },
        { mac: 'not-a-mac' },
        { name: 'unidentified' },
      ],
    },
  }
  expect(microOtterEndpointEvidence(document, source)).toEqual([
    { macAddress: primary, addresses: [{ address: '2001:db8::10' }], source },
    { macAddress: secondary, addresses: [], source },
  ])
  expect(matchesMicroOtterTarget(document, primary, 'fe80::a')).toBe(false)
  expect(matchesMicroOtterTarget(document, primary, '2001:0db8::10')).toBe(true)
  expect(matchesMicroOtterTarget(document, primary, '127.0.0.1')).toBe(false)
})

it.each([
  [
    'conflicting transport peer',
    { ipAddress: '192.0.2.11', raw: { ...report.raw, acquisition: { transportPeer: target } } },
  ],
  ['conflicting MAC in wire fields', { fields: { macAddress: secondary } }],
  [
    'stale self-report from a different selected interface',
    {
      source: 'self-report',
      raw: {
        microOtterInventory: { ...report.raw.microOtterInventory, status: { network: 'error' } },
      },
    },
  ],
])('retains the rejected observation without importing an asset: %s', (_case, patch) => {
  const observation = { ...report, ...patch }
  const result = parse({
    scan: { ...scan, interface: { ...scan.interface, macAddress: secondary } },
    devices: [{ ...device, observations: [observation] }],
  })
  expect(result.assets).toEqual([])
  expect(result.unresolved).toEqual([
    {
      ...observation,
      warnings: ['Host inventory could not be matched to a current interface.'],
    },
  ])
})

it('preserves independent endpoint evidence and adds the source to legacy protocol lists once', () => {
  const legacySelfReport = {
    ...report,
    source: 'self-report',
    fields: { protocols: ['https'], networkMask: 'invalid mask' },
    raw: {},
  }
  const [asset] = parse({
    devices: [
      {
        ...device,
        interfaces: [
          { key: 'arp:eth0', source: 'arp', macAddress: primary, ipAddresses: [target] },
        ],
        observations: [report, legacySelfReport],
      },
    ],
  }).assets
  expect(asset.endpoints).toContainEqual(
    expect.objectContaining({ source: 'arp', addresses: [{ address: target }] }),
  )
  expect(asset.observations?.[1]).toMatchObject({
    fields: { protocols: ['https', 'self-report'] },
    mergeFields: { protocols: ['https', 'self-report'] },
  })
  expect(asset.observations?.[1].mergeFields).not.toHaveProperty('networkMask')
})

it('imports discovery-only micro-otter observations with actionable warnings instead of failing', () => {
  const passwordDiscovery = {
    source: 'micro-otter',
    observedAt,
    ipAddress: target,
    macAddress: primary,
    fields: {
      ipAddress: target,
      lastSeen: observedAt,
      macAddress: primary,
      networkAdapterVendor: 'Raspberry Pi Trading Ltd',
      protocols: ['micro-otter'],
      status: 'online',
      summary: 'Micro-Otter agent v0.2.4 (password authentication required)',
      // Unverified inventory fields must not be merged without a validated inventory document.
      hostname: 'unverified-host',
      description: 'Siemens, SIMATIC S7, CPU 1513F-1 PN, 6ES7 513-1FM03-0AB0, HW: 5, FW: V4.1.2',
    },
    raw: {
      authMode: 'password',
      authenticated: false,
      endpoint: `https://${target}:7984/`,
      inventoryCollected: false,
      port: 7984,
      trustMode: 'unpinned',
    },
    warnings: [],
  }
  const mtlsDiscovery = {
    source: 'micro-otter',
    observedAt,
    ipAddress: target,
    macAddress: primary,
    fields: { protocols: ['micro-otter'] },
    raw: { authMode: 'mtls_pq', authenticated: false, inventoryCollected: false },
    warnings: [],
  }
  const unauthenticatedDiscovery = {
    source: 'micro-otter',
    observedAt,
    macAddress: primary,
    fields: {},
    raw: { authenticated: false },
    warnings: [],
  }
  const notCollectedDiscovery = {
    source: 'micro-otter',
    observedAt,
    fields: {},
    raw: { inventoryCollected: false },
    warnings: [],
  }
  const passwordFallbackDiscovery = {
    source: 'micro-otter',
    observedAt,
    fields: {},
    raw: { authMode: 'password', inventoryCollected: false },
    warnings: [],
  }

  const parsed = parse({
    devices: [
      {
        ...device,
        observations: [
          passwordDiscovery,
          mtlsDiscovery,
          unauthenticatedDiscovery,
          notCollectedDiscovery,
          passwordFallbackDiscovery,
        ],
      },
    ],
    unresolved: [
      {
        source: 'micro-otter',
        observedAt,
        ipAddress: '192.0.2.99',
        fields: {
          ipAddress: '192.0.2.99',
          summary: 'Micro-Otter agent v0.2.4 (password authentication required)',
        },
        raw: { authMode: 'password', authenticated: false, inventoryCollected: false },
        warnings: [],
      },
      {
        source: 'micro-otter',
        observedAt,
        fields: {},
        raw: { endpoint: 'https://192.0.2.100:7984/', inventoryCollected: false },
        warnings: [],
      },
      {
        source: 'micro-otter',
        observedAt,
        fields: {},
        raw: { inventoryCollected: false },
        warnings: [],
      },
    ],
  })

  expect(parsed.assets).toHaveLength(1)
  expect(parsed.assets[0].hostname).toBeUndefined()
  expect(parsed.assets[0].vendor).toBeUndefined()
  expect(parsed.assets[0].observations?.[0].warnings).toEqual([
    `Micro-Otter inventory was not collected for ${target} (${primary}): Micro-Otter agent v0.2.4 (password authentication required). Configure Micro-Otter password credentials for this scan and re-scan to collect host inventory.`,
  ])
  expect(parsed.warnings).toEqual(
    expect.arrayContaining([
      `Micro-Otter inventory was not collected for ${target} (${primary}): Micro-Otter agent v0.2.4 (password authentication required). Configure Micro-Otter password credentials for this scan and re-scan to collect host inventory.`,
      `Micro-Otter inventory was not collected for ${target} (${primary}): mTLS authentication failed or is not configured. Configure Micro-Otter mTLS client credentials for this scan and re-scan to collect host inventory.`,
      `Micro-Otter inventory was not collected for ${primary}: authentication failed or is required.`,
      `Micro-Otter inventory was not collected for ${primary}: host inventory was not collected.`,
      `Micro-Otter inventory was not collected for ${primary}: password authentication failed or is not configured. Configure Micro-Otter password credentials for this scan and re-scan to collect host inventory.`,
      'Micro-Otter inventory was not collected for 192.0.2.99: Micro-Otter agent v0.2.4 (password authentication required). Configure Micro-Otter password credentials for this scan and re-scan to collect host inventory.',
      'Micro-Otter inventory was not collected for https://192.0.2.100:7984/: host inventory was not collected.',
      'Micro-Otter inventory was not collected for unknown target: host inventory was not collected.',
    ]),
  )
  expect(parsed.unresolved?.[0]).toMatchObject({
    source: 'micro-otter',
    warnings: [
      'Micro-Otter inventory was not collected for 192.0.2.99: Micro-Otter agent v0.2.4 (password authentication required). Configure Micro-Otter password credentials for this scan and re-scan to collect host inventory.',
    ],
  })
})

it('preserves unresolved legacy and unknown evidence but rejects malformed unresolved reports', () => {
  const legacy = { ...report, source: 'self-report', raw: {} }
  const unknown = { ...report, source: 'unrecognized', raw: {} }
  expect(parse({ unresolved: [legacy, unknown] }).unresolved).toEqual([legacy, unknown])
  expect(() =>
    parse({ unresolved: [{ ...report, raw: { inventory: { ...inventory, schema_version: 2 } } }] }),
  ).toThrow(/unresolved\[0\].raw.microOtterInventory is invalid: schema_version must be 1/)
  expect(() => parse({ unresolved: [{ ...report, observedAt: 'missing' }] })).toThrow(
    /unresolved\[0\].observedAt is invalid/,
  )
  expect(() => parse({ unresolved: [{ ...report, warnings: [null] }] })).toThrow(
    /unresolved\[0\] is invalid/,
  )
})

it('rejects invalid scan, observation, and interface envelopes at their own boundaries', () => {
  expect(() =>
    parse({ scan: { ...scan, interface: { ...scan.interface, addresses: [4] } } }),
  ).toThrow('Otter scan metadata is invalid.')
  expect(() => parse({ warnings: {} })).toThrow(/unresolved observations, warnings, and errors/)
  expect(() =>
    parse({ devices: [{ ...device, observations: [{ ...report, fields: null }] }] }),
  ).toThrow(/devices\[0\].observations\[0\] is invalid/)
  expect(() =>
    parse({ devices: [{ ...device, interfaces: [{ key: 'eth0', source: ' ' }] }] }),
  ).toThrow(/devices\[0\].interfaces\[0\] is invalid/)
})

it('rejects oversized nesting and unrepresentable BSON keys while accepting ordinary custom facts', () => {
  let custom = {}
  for (let depth = 0; depth < 95; depth++) custom = { nested: custom }
  expect(() => parse({ unresolved: [{ ...report, raw: { custom } }] })).toThrow(
    /evidence storage nesting limit/,
  )
  expect(() => assertOtterEvidenceFits(custom, 'inventory')).toThrow(/evidence storage nesting/)
  expect(() => assertOtterEvidenceFits({ 'invalid\0key': true }, 'inventory')).toThrow()
  expect(() => assertOtterEvidenceFits({ backupEnabled: false }, 'inventory')).not.toThrow()
})

it('shows last collection separately for retained hardware and partially collected security', () => {
  const lastSuccess = extractMicroOtterLastSuccess({
    microOtterLastSuccess: {
      hardware: collectedAt,
      os: 12,
      network: 'yesterday',
      other: observedAt,
    },
  })
  expect(lastSuccess).toEqual({ hardware: collectedAt })
  const html = renderToStaticMarkup(
    <HostInventory
      snapshot={{
        source,
        observedAt,
        lastSuccess,
        inventory: {
          ...inventory,
          status: { hardware: 'stale', security: 'partial', network: 'pending' },
          identity: { smbios_uuid: inventory.agent.id },
          hardware: { tpm: { version: '2.0' } },
          security: { firewall: { status: 'Unknown' }, disk_encryption: { status: 'Unknown' } },
          network: {},
          custom: { unknown_value: null },
        },
      }}
    />,
  )
  expect(html).toContain('Stale (retained values)')
  expect(html).toContain(`Last successful collection: ${formatDateTime(collectedAt)}`)
  expect(html).toContain('Partially collected')
  expect(html).toContain('Pending')
  expect(html).toContain('TPM (from hardware inventory)')
  expect(html).toContain(`<code>${inventory.agent.id}</code>`)
  expect(html).not.toContain('unknown_value')
  expect(html).not.toContain('<th scope="col">Interface</th>')
})

it('renders standalone summaries when collectors return only partial device details', () => {
  const html = renderToStaticMarkup(
    <>
      <HostHardwareSummary
        source={source}
        observedAt={observedAt}
        hardware={{ cpu: { model: 'Example CPU' }, memory_modules: [{ capacity_bytes: 4096 }] }}
      />
      <HostHardwareSummary
        source={source}
        observedAt={observedAt}
        hardware={{ motherboard: { model: 'Example board' }, tpm: {} }}
      />
      <HostSecuritySummary source={source} observedAt={observedAt} security={{}} />
      <HostSecuritySummary
        source={source}
        observedAt={observedAt}
        security={{ firewall: { profiles: [{ rules: ['allow-local'] }] } }}
      />
    </>,
  )
  expect(html).toContain(formatDateTime(observedAt))
  expect(html).toContain('Example CPU')
  expect(html).toContain('1 DIMM')
  expect(html).toContain('Example board')
  expect(html).toContain('rules: [&quot;allow-local&quot;]')
  expect(html).not.toContain('S/N undefined')
  expect(html).not.toContain('undefined cores')
})
