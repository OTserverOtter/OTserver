import { randomUUID } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import inventoryConformance from '../../otserver-otter/micro-otter/contracts/inventory-v1.conformance.json'
import { OtterProfiles } from '../../src/collections/Otter'
import {
  validateInternalMicroOtterConfig,
  validateOtterConfiguration,
  validateSelfReportConfig,
} from '../../src/otter/security'

import {
  extractMicroOtterInventory,
  findRawMicroOtterInventory,
  mapMicroOtterInventoryFields,
  microOtterEndpointEvidence,
  validateMicroOtterInventoryV1,
  type MicroOtterInventoryV1,
} from '../../src/importers/microOtter'

const minimalDoc = (): MicroOtterInventoryV1 => ({
  schema: 'micro-otter.inventory',
  schema_version: 1,
  agent: { version: '0.2.0', id: randomUUID() },
})

describe('Micro-Otter inventory-v1 validator and mapper', () => {
  it.each(inventoryConformance.cases)('matches shared contract: $name', ({ patch, valid }) => {
    expect(validateMicroOtterInventoryV1({ ...inventoryConformance.base, ...patch }).valid).toBe(
      valid,
    )
  })

  it('keeps actionable errors for invalid nested inventory fields', () => {
    const inventory = minimalDoc()
    expect(
      validateMicroOtterInventoryV1({ ...inventory, agent: { ...inventory.agent, id: 'bad' } }),
    ).toEqual({ valid: false, error: 'agent.id must be a UUID.' })
    expect(
      validateMicroOtterInventoryV1({
        ...inventory,
        network: { interfaces: [{ addresses: [{ ip: '192.0.2.1', prefix: 129 }] }] },
      }),
    ).toEqual({
      valid: false,
      error: 'network.interfaces[0].addresses[0].prefix must be an integer from 0 to 128.',
    })
  })

  it('validates minimal and complete documents and rejects invalid shapes across every section', () => {
    const valid = minimalDoc()
    expect(validateMicroOtterInventoryV1(valid)).toEqual({ valid: true, document: valid })

    expect(findRawMicroOtterInventory(null)).toBeUndefined()
    expect(findRawMicroOtterInventory({ microOtterInventory: valid })).toEqual(valid)
    expect(findRawMicroOtterInventory(valid)).toEqual(valid)
    expect(findRawMicroOtterInventory({ inventory: valid })).toEqual(valid)
    expect(findRawMicroOtterInventory({ other: true })).toBeUndefined()
    expect(extractMicroOtterInventory({ microOtterInventory: valid })).toEqual(valid)
    expect(extractMicroOtterInventory({ microOtterInventory: { bad: true } })).toBeUndefined()
    expect(extractMicroOtterInventory({})).toBeUndefined()

    const invalidCases: unknown[] = [
      null,
      [],
      { ...valid, extra: 1 },
      { ...valid, schema: 'wrong' },
      { ...valid, schema_version: 2 },
      { ...valid, agent: null },
      { ...valid, agent: { version: '0.2.0', id: valid.agent.id, extra: 1 } },
      { ...valid, agent: { version: '', id: valid.agent.id } },
      { ...valid, agent: { version: '0.2.0', id: 'bad' } },
      { ...valid, identity: [] },
      { ...valid, identity: { unknown: 'x' } },
      { ...valid, identity: { hostname: 123 } },
      { ...valid, identity: { smbios_uuid: 'bad-uuid' } },
      { ...valid, identity: { virtualized: 'yes' } },
      { ...valid, hardware: 'bad' },
      { ...valid, hardware: { extra: 1 } },
      { ...valid, hardware: { cpu: 'bad' } },
      { ...valid, hardware: { cpu: { cores: -1 } } },
      { ...valid, hardware: { cpu: { threads: 1.5 } } },
      { ...valid, hardware: { memory_bytes: -1 } },
      { ...valid, hardware: { memory_modules: 'bad' } },
      { ...valid, hardware: { memory_modules: ['bad'] } },
      { ...valid, hardware: { memory_modules: [{ capacity_bytes: -1 }] } },
      { ...valid, hardware: { memory_modules: [{ speed_mhz: -1 }] } },
      { ...valid, hardware: { motherboard: 'bad' } },
      { ...valid, hardware: { motherboard: { model: 7 } } },
      { ...valid, hardware: { bios: 'bad' } },
      { ...valid, hardware: { bios: { version: 7 } } },
      { ...valid, hardware: { storage: 'bad' } },
      { ...valid, hardware: { storage: ['bad'] } },
      { ...valid, hardware: { storage: [{ capacity_bytes: -5 }] } },
      { ...valid, hardware: { graphics: 'bad' } },
      { ...valid, hardware: { graphics: ['bad'] } },
      { ...valid, hardware: { graphics: [{ memory_bytes: -1 }] } },
      { ...valid, hardware: { tpm: 'bad' } },
      { ...valid, hardware: { tpm: { present: 'yes' } } },
      { ...valid, hardware: { tpm: { enabled: 1 } } },
      { ...valid, hardware: { tpm: { version: 2 } } },
      { ...valid, os: 'bad' },
      { ...valid, os: { family: 'freebsd' } },
      { ...valid, os: { install_date: 'not-a-date' } },
      { ...valid, os: { last_boot_time: 'not-a-date' } },
      { ...valid, network: 'bad' },
      { ...valid, network: { interfaces: 'bad' } },
      { ...valid, network: { interfaces: ['bad'] } },
      { ...valid, network: { interfaces: [{ virtual: 'no' }] } },
      { ...valid, network: { interfaces: [{ speed_mbps: -1 }] } },
      { ...valid, network: { interfaces: [{ vlan_id: 4096 }] } },
      { ...valid, network: { interfaces: [{ addresses: 'bad' }] } },
      { ...valid, network: { interfaces: [{ addresses: ['bad'] }] } },
      { ...valid, network: { interfaces: [{ addresses: [{ ip: 123, prefix: 24 }] }] } },
      { ...valid, network: { interfaces: [{ addresses: [{ ip: '192.0.2.1', prefix: 129 }] }] } },
      { ...valid, network: { default_gateways: [123] } },
      { ...valid, network: { dns_servers: 'bad' } },
      { ...valid, software: 'bad' },
      { ...valid, software: ['bad'] },
      { ...valid, software: [{ name: '' }] },
      { ...valid, software: [{ name: 'pkg', install_date: 'bad' }] },
      { ...valid, security: 'bad' },
      { ...valid, security: { secure_boot: 'yes' } },
      { ...valid, security: { tpm: { extra: 1 } } },
      { ...valid, security: { firewall: 'bad' } },
      { ...valid, security: { firewall: { enabled: 'yes' } } },
      { ...valid, security: { firewall: { status: 1 } } },
      { ...valid, security: { firewall: { profiles: [123] } } },
      { ...valid, security: { disk_encryption: 'bad' } },
      { ...valid, security: { disk_encryption: { enabled: 'yes' } } },
      { ...valid, security: { disk_encryption: { status: 1 } } },
      { ...valid, security: { disk_encryption: { volumes: [123] } } },
      { ...valid, security: { security_software: 'bad' } },
      { ...valid, security: { security_software: ['bad'] } },
      { ...valid, security: { security_software: [{ enabled: 'yes' }] } },
      { ...valid, security: { security_software: [{ up_to_date: 'no' }] } },
      { ...valid, security: { os_updates: 'bad' } },
      { ...valid, security: { os_updates: { last_checked: 'bad' } } },
      { ...valid, security: { os_updates: { pending_count: -1 } } },
      { ...valid, security: { os_updates: { installed_count: -1 } } },
      { ...valid, custom: 'bad' },
      { ...valid, overrides: 'bad' },
      { ...valid, overrides: { 'identity.hostname': 'bad' } },
      { ...valid, overrides: { 'identity.hostname': { source: 'unknown' } } },
      { ...valid, status: 'bad' },
      { ...valid, status: { identity: 'bad-state' } },
    ]
    for (const candidate of invalidCases) {
      expect(validateMicroOtterInventoryV1(candidate).valid).toBe(false)
    }
  })

  it('maps Windows and Linux OS metadata, CIDR masks, security software, and multi-interface endpoints', () => {
    const winDoc: MicroOtterInventoryV1 = {
      ...minimalDoc(),
      identity: {
        hostname: 'eng-ws-01',
        manufacturer: 'HP',
        model: 'ZBook',
        asset_type: 'workstation',
      },
      os: {
        family: 'windows',
        distribution: 'Windows 11',
        edition: 'Enterprise',
        version: '23H2',
        build: '22631',
        revision: '4169',
        architecture: 'x86_64',
      },
      network: {
        default_gateways: ['192.0.2.1'],
        interfaces: [
          {
            name: 'lo',
            type: 'loopback',
            mac: '00:00:00:00:00:00',
            addresses: [{ ip: '127.0.0.1', prefix: 8 }],
          },
          {
            name: 'Ethernet0',
            type: 'ethernet',
            mac: '02:aa:bb:cc:dd:01',
            addresses: [{ ip: '192.0.2.42', prefix: 25 }],
            virtual: false,
          },
        ],
      },
      security: {
        firewall: { enabled: true, profiles: [{ name: 'Domain', enabled: true }] },
        disk_encryption: { enabled: true, volumes: [{ drive: 'C:', status: 'encrypted' }] },
        security_software: [
          { name: 'Microsoft Defender', enabled: true, up_to_date: false },
          { name: 'Legacy AV', enabled: false },
        ],
      },
    }
    expect(validateMicroOtterInventoryV1(winDoc)).toMatchObject({ valid: true })
    expect(mapMicroOtterInventoryFields(winDoc, { primaryIP: '192.0.2.42' })).toMatchObject({
      description: 'Windows x86_64 workstation',
      endpointProtection: 'Microsoft Defender (enabled, out of date); Legacy AV (disabled)',
      gatewayAddress: '192.0.2.1',
      hostname: 'eng-ws-01',
      ipAddress: '192.0.2.42',
      model: 'ZBook',
      name: 'eng-ws-01',
      networkMask: '255.255.255.128',
      operatingSystem: 'Windows 11 Enterprise 23H2',
      operatingSystemVendor: 'Microsoft',
      operatingSystemVersion: '23H2 (Build 22631.4169)',
      osAccuracy: 100,
      status: 'online',
      vendor: 'HP',
    })

    const endpoints = microOtterEndpointEvidence(winDoc, 'micro-otter')
    expect(endpoints).toEqual([
      {
        macAddress: '02:AA:BB:CC:DD:01',
        interfaceKey: 'micro-otter:Ethernet0',
        name: 'Ethernet0',
        addresses: [
          { address: '192.0.2.42', networkMask: '255.255.255.128', gatewayAddress: '192.0.2.1' },
        ],
        source: 'micro-otter',
      },
    ])

    for (const [distribution, expectedVendor] of [
      ['rhel', 'Red Hat'],
      ['sles', 'SUSE'],
      ['alpine', 'Alpine Linux'],
      ['rocky', 'Rocky Enterprise Software Foundation'],
      ['alma', 'AlmaLinux OS Foundation'],
      ['custom-rtos', undefined],
    ] as const) {
      const mapped = mapMicroOtterInventoryFields({
        ...minimalDoc(),
        os: { family: 'linux', distribution, kernel_version: '6.6.0' },
      })
      expect(mapped.operatingSystemVendor).toBe(expectedVendor)
      expect(mapped.operatingSystemVersion).toBe('Linux 6.6.0')
    }

    // Additional OS version and network interface selection fallbacks.
    expect(
      mapMicroOtterInventoryFields({
        ...minimalDoc(),
        os: { family: 'windows', build: '19045' },
        network: {
          interfaces: [{ name: 'eth0', addresses: [{ ip: '10.0.0.1', prefix: 0 }] }],
        },
      }),
    ).toMatchObject({
      operatingSystemVersion: 'Build 19045',
      ipAddress: '10.0.0.1',
      networkMask: '0.0.0.0',
    })
    expect(
      mapMicroOtterInventoryFields({
        ...minimalDoc(),
        os: { family: 'linux', version: '24.04' },
        network: {
          interfaces: [
            { name: 'virt0', virtual: true, addresses: [{ ip: '10.0.0.2', prefix: 32 }] },
          ],
        },
      }),
    ).toMatchObject({
      operatingSystemVersion: '24.04',
      ipAddress: '10.0.0.2',
      networkMask: '255.255.255.255',
    })
    expect(
      mapMicroOtterInventoryFields({
        ...minimalDoc(),
        os: { build: '100' },
      }),
    ).toMatchObject({
      operatingSystemVersion: '100',
    })
  })

  it('validates internal Micro-Otter server and self-report collector configurations', () => {
    expect(
      validateInternalMicroOtterConfig({
        enabled: true,
        port: 7984,
        listenAddresses: ['0.0.0.0'],
        allowedNetworks: ['127.0.0.0/8', '192.168.1.0/24'],
        authMode: 'password',
        username: 'micro-otter',
        sections: {
          identity: true,
          hardware: true,
          os: true,
          network: true,
          software: false,
          security: true,
        },
        excludeFields: ['hardware.serial_number'],
      }),
    ).toMatchObject({ enabled: true, port: 7984, authMode: 'password' })

    expect(() => validateInternalMicroOtterConfig({ enabled: true, authMode: 'mtls_pq' })).toThrow(
      /client CA certificate/i,
    )

    expect(() => validateInternalMicroOtterConfig({ allowedNetworks: ['not-a-cidr'] })).toThrow(
      /CIDR/i,
    )

    expect(() => validateSelfReportConfig({ excludeFields: ['bad..path'] })).toThrow(
      /dot-delimited/i,
    )

    expect(
      validateOtterConfiguration({
        targets: ['192.168.1.0/24'],
        selfReport: true,
        selfReportConfig: {
          sections: { software: false },
          excludeFields: ['hardware.serial_number'],
        },
      }),
    ).toMatchObject({ selfReport: true })
  })

  it('keeps Micro-Otter scan settings and credentials directly accessible in configuration tabs', () => {
    const configGroup = OtterProfiles.fields.find(
      (field) => 'name' in field && field.name === 'configuration',
    )
    expect(configGroup && configGroup.type === 'group').toBe(true)
    const tabsField =
      configGroup && configGroup.type === 'group'
        ? configGroup.fields.find((field) => field.type === 'tabs')
        : undefined
    expect(tabsField && tabsField.type === 'tabs').toBe(true)
    const tabs = tabsField && tabsField.type === 'tabs' ? tabsField.tabs : []
    expect(tabs.map((tab) => tab.label)).toEqual([
      'General',
      'Protocols & Features',
      'Protocol Configuration',
      'Micro-Otter',
      'Credentials',
    ])

    const protocolsTab = tabs[1]
    const sectionLabels = protocolsTab.fields
      .filter((field) => field.type === 'collapsible')
      .map((field) => field.label)
    expect(sectionLabels).toEqual(['Disable protocols', 'Activate features'])

    const disableSection = protocolsTab.fields.find(
      (field) => field.type === 'collapsible' && field.label === 'Disable protocols',
    )
    const disableNames =
      disableSection && disableSection.type === 'collapsible'
        ? disableSection.fields.map((field) => ('name' in field ? field.name : ''))
        : []
    expect(disableNames).toContain('noMelsec')
    expect(disableNames).not.toContain('melsec')
    expect(disableNames).not.toContain('melsecEndpoints')

    const activateSection = protocolsTab.fields.find(
      (field) => field.type === 'collapsible' && field.label === 'Activate features',
    )
    const activateNames =
      activateSection && activateSection.type === 'collapsible'
        ? activateSection.fields.map((field) => ('name' in field ? field.name : ''))
        : []
    expect(activateNames).toEqual(['allowDcpSource', 'selfReport'])

    const protocolConfigTab = tabs[2]
    const configSectionLabels = protocolConfigTab.fields
      .filter((field) => field.type === 'collapsible')
      .map((field) => field.label)
    expect(configSectionLabels).toEqual([
      'Beckhoff ADS',
      'MELSEC',
      'OPC UA',
      'Self-report (Internal Micro-Otter collector)',
    ])
    const melsecConfigSection = protocolConfigTab.fields.find(
      (field) => field.type === 'collapsible' && field.label === 'MELSEC',
    )
    expect(
      melsecConfigSection && melsecConfigSection.type === 'collapsible'
        ? melsecConfigSection.fields
        : [],
    ).toEqual([expect.objectContaining({ name: 'melsecEndpoints', type: 'json' })])

    expect(tabs[3].fields).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ name: 'microOtter', type: 'checkbox', defaultValue: false }),
        expect.objectContaining({
          name: 'microOtterAuthMode',
          type: 'select',
          defaultValue: 'auto',
        }),
      ]),
    )
    expect(tabs[4].fields).toContainEqual(
      expect.objectContaining({
        name: 'credentialSettings',
        type: 'ui',
        admin: { components: { Field: '@/components/OtterCredentialsField' } },
      }),
    )
  })
})
