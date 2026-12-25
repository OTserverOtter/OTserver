import config from '@/payload.config'
import { siteTypeID } from '../siteType'
import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'
import { randomBytes, randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { getPayload, handleEndpoints, type Payload } from 'payload'

import { ensureAssetClass } from '../../src/collections/AssetClasses'
import { getAuditChanges } from '../../src/collections/AuditLogs'
import { ensureAdminRole } from '../../src/collections/UserRoles'
import { parseOTserverOtter } from '../../src/importers/otserverOtter'
import { validateMicroOtterInventoryV1 } from '../../src/importers/microOtter'
import { loadAssetPanel } from '../../src/application/assetPanel'

const randomMAC = () =>
  `02:${randomBytes(5).toString('hex').toUpperCase().match(/.{2}/g)?.join(':')}`

const exportFile = (localMAC: string, remoteMAC: string) => ({
  format: 'otserver-scan',
  schemaVersion: 2,
  scanner: { name: 'OTserver Otter', version: '0.2.0', npcapVersion: '1.83' },
  scan: {
    id: randomUUID(),
    startedAt: '2026-08-10T10:00:00Z',
    finishedAt: '2026-08-10T10:01:00Z',
    targets: ['192.0.2.0/24'],
    interface: {
      id: 'test',
      name: 'Test adapter',
      macAddress: localMAC,
      addresses: ['192.0.2.1/24'],
    },
    partial: true,
  },
  devices: [
    {
      macAddress: localMAC,
      macAddresses: [localMAC],
      ipAddresses: ['192.0.2.10'],
      interfaces: [
        {
          key: 'ifIndex:1',
          source: 'snmp',
          name: 'eth0',
          description: 'Control interface',
          macAddress: localMAC,
          ipAddresses: [],
          adminStatus: 'up',
          operStatus: 'up',
          speed: 1_000_000_000,
          mtu: 1500,
          raw: { ifType: 6 },
        },
      ],
      ports: [
        {
          key: 'udp:137',
          source: 'netbios',
          interfaceKey: 'ifIndex:1',
          portId: '137',
          description: 'NetBIOS Name Service',
          macAddress: localMAC,
          vlans: [10],
          raw: { state: 'open' },
        },
      ],
      observations: [
        {
          source: 'arp',
          observedAt: '2026-08-10T10:00:05Z',
          ipAddress: '192.0.2.10',
          macAddress: localMAC,
          fields: {
            description: 'ARP description',
            firmwareVersion: 'ARP-FW',
            gatewayAddress: '192.0.2.1',
            hardwareVersion: 'ARP-HW',
            ipAddress: '192.0.2.10',
            lastSeen: '2026-08-10T10:00:05Z',
            location: 'ARP location',
            macAddress: localMAC,
            model: 'ARP model',
            name: 'ARP name',
            networkMask: '255.255.255.0',
            operatingSystem: 'ARP OS',
            osAccuracy: 60,
            protocols: ['other'],
            serialNumber: 'ARP-SERIAL',
            status: 'online',
          },
          raw: { ouiVendor: 'Siemens AG' },
          warnings: ['ARP warning'],
        },
        {
          source: 'netbios',
          observedAt: '2026-08-10T10:00:06Z',
          ipAddress: '192.0.2.10',
          fields: {
            name: 'MAIN-PLC',
            protocols: ['netbios'],
          },
          raw: {
            names: [{ name: 'MAIN-PLC', suffix: 0, flags: 1024, group: false }],
            workgroup: 'OTLAB',
            unitId: '00:00:00:00:00:00',
          },
          warnings: [],
        },
        {
          source: 'profinet-dcp',
          observedAt: '2026-08-10T10:00:10Z',
          fields: {
            macAddress: localMAC,
            model: 'SIMATIC S7-1500 CPU',
            name: 'Main PLC',
            protocols: ['profinet'],
          },
          raw: { deviceId: 1 },
          warnings: [],
        },
        {
          source: 'niagara-fox',
          observedAt: '2026-08-10T10:00:20Z',
          fields: {
            macAddress: localMAC,
            operatingSystem: 'Embedded Linux',
            protocols: ['niagara-fox'],
          },
          raw: { ports: [] },
          warnings: [],
        },
        {
          source: 'opc-ua',
          observedAt: '2026-08-10T10:00:25Z',
          fields: {
            catalogNumber: '6ES7 515-2AM02-0AB0',
            macAddress: localMAC,
            name: 'LAB-ASSET-1',
            model: 'OPC UA Lab Device',
            serialNumber: 'OPCLAB0001',
            firmwareVersion: '2.1.0',
            location: 'Plant1/Line3/Cell2',
            description: 'Test Device',
            status: 'online',
            protocols: ['opc-ua'],
            protocolMetadata: { profile: 'DI' },
          },
          raw: {
            endpointUrl: 'opc.tcp://192.0.2.10:4840',
            applicationUri: 'urn:otserver:lab:opcua:server',
            listeners: [
              {
                address: '192.0.2.10',
                port: 4840,
                route: ['backplane', 'slot=1'],
                transport: 'tcp',
              },
            ],
            userTokenPolicies: ['anonymous'],
          },
          warnings: [],
        },
        {
          source: 'dnp3',
          observedAt: '2026-08-10T10:00:26Z',
          fields: { macAddress: localMAC, protocols: ['dnp3'] },
          raw: { masterAddress: 1, outstationAddress: 1 },
          warnings: [],
        },
        {
          source: 'iec61850',
          observedAt: '2026-08-10T10:00:27Z',
          fields: { macAddress: localMAC, hardwareVersion: 'HW-2', protocols: ['iec61850'] },
          raw: { logicalDevices: ['LD0'] },
          warnings: [],
        },
        {
          source: 'modbus-tcp',
          observedAt: '2026-08-10T10:00:28Z',
          fields: { macAddress: localMAC, protocols: ['modbus-tcp'] },
          raw: { unitId: 1 },
          warnings: [],
        },
      ],
    },
    {
      macAddress: remoteMAC,
      macAddresses: [remoteMAC],
      ipAddresses: [],
      interfaces: [],
      ports: [],
      observations: [
        {
          source: 's7',
          observedAt: '2026-08-10T10:00:11Z',
          fields: {
            macAddress: remoteMAC,
            name: 'Remote IO',
            protocols: ['s7', 'ethernet-ip', 'ethernet-ip'],
          },
          raw: {},
          warnings: [],
        },
      ],
    },
  ],
  links: [
    {
      source: 'lldp',
      observedAt: '2026-08-10T10:00:30Z',
      local: {
        macAddress: localMAC,
        stationName: 'Main PLC',
        interfaceKey: 'ifIndex:1',
        portId: '1',
        portMac: localMAC,
      },
      remote: {
        macAddress: remoteMAC,
        stationName: 'Remote IO',
        interfaceKey: 'ifIndex:2',
        portId: '2',
        portMac: remoteMAC,
      },
      raw: { chassisIdSubtype: 4 },
    },
  ],
  unresolved: [
    {
      source: 'unknown',
      observedAt: '2026-08-10T10:00:40Z',
      ipAddress: '198.51.100.10',
      macAddress: remoteMAC,
      fields: { name: 'Unresolved target' },
      raw: ['opaque'],
      warnings: ['Unresolved warning'],
    },
  ],
  warnings: ['Scan warning'],
  errors: ['Scan error'],
})

type MutableExport = {
  [key: string]: unknown
  devices: Array<{
    [key: string]: unknown
    macAddress: string
    observations?: Array<{
      [key: string]: unknown
      fields?: Record<string, unknown>
      observedAt?: unknown
      source?: unknown
    }>
  }>
  errors: unknown[]
  links: Array<{
    [key: string]: unknown
    local: { macAddress: unknown }
    observedAt: unknown
    source: unknown
  }>
  warnings: unknown[]
}

const mutableExport = (localMAC: string, remoteMAC: string) =>
  exportFile(localMAC, remoteMAC) as unknown as MutableExport

describe('OTserver Otter importer', () => {
  it('accepts the minimal known-vulnerability PLC fixture', async () => {
    const input = await readFile(
      new URL('../otserver_otter_files/OTserver-Otter-known-vulnerability.json', import.meta.url),
      'utf8',
    )
    const result = parseOTserverOtter(input)

    expect(result.assets).toHaveLength(1)
    expect(result.assets[0]).toMatchObject({
      firmwareVersion: 'V2.8.0',
      model: 'SIMATIC S7-1500 CPU',
      name: 'Demo S7-1500 PLC',
      vendor: 'Siemens AG',
    })
    expect(result.assets[0].observations?.[1]).toMatchObject({
      fields: { protocols: ['netbios'] },
      ports: [{ key: 'udp:137', source: 'netbios' }],
      quality: 'medium',
      raw: { unitId: '00:00:00:00:00:00', workgroup: 'OTLAB' },
      source: 'netbios',
    })
  })

  it('checks shared scan and passive status fixtures against their canonical schemas', async () => {
    const contractFile = (name: string) =>
      readFile(new URL(`../../otserver-otter/contracts/${name}`, import.meta.url), 'utf8')
    const [
      schemaJSON,
      validJSON,
      invalidJSON,
      passiveSchemaJSON,
      passiveValidJSON,
      passiveInvalidJSON,
    ] = await Promise.all([
      contractFile('otserver-scan-v2.schema.json'),
      contractFile('otserver-scan-v2-valid.json'),
      contractFile('otserver-scan-v2-invalid.json'),
      contractFile('otserver-passive-status-v1.schema.json'),
      contractFile('otserver-passive-status-v1.valid.json'),
      contractFile('otserver-passive-status-v1.invalid.json'),
    ])
    const ajv = new Ajv2020({
      allErrors: true,
      allowUnionTypes: true,
      strict: true,
      strictRequired: false,
    })
    addFormats(ajv)
    const validate = ajv.compile(JSON.parse(schemaJSON))
    const validatePassive = ajv.compile(JSON.parse(passiveSchemaJSON))
    const valid = JSON.parse(validJSON)
    const invalid = JSON.parse(invalidJSON)

    expect(validate(valid)).toBe(true)
    expect(validate(invalid)).toBe(false)
    expect(validatePassive(JSON.parse(passiveValidJSON))).toBe(true)
    expect(validatePassive(JSON.parse(passiveInvalidJSON))).toBe(false)
    expect(
      validate.errors?.some(
        ({ instancePath, keyword }) => instancePath === '/scan/id' && keyword === 'format',
      ),
    ).toBe(true)
    const imported = parseOTserverOtter(validJSON)
    expect(imported.assets).toHaveLength(3)
    expect(
      imported.assets.find(({ macAddress }) => macAddress === '02:10:00:00:00:02'),
    ).toMatchObject({
      name: 'Remote I/O',
      observations: expect.arrayContaining([
        expect.objectContaining({
          source: 'arp',
          quality: 'medium',
          fields: expect.objectContaining({ name: 'Remote I/O', status: 'online' }),
          mergeFields: expect.objectContaining({ name: 'Remote I/O', status: 'online' }),
          raw: {},
        }),
        expect.objectContaining({
          source: 'http',
          quality: 'low',
          mergeFields: expect.objectContaining({ protocols: ['http'] }),
          raw: expect.objectContaining({ protocol: 'http', port: 80 }),
        }),
        expect.objectContaining({
          source: 'https',
          quality: 'low',
          mergeFields: expect.objectContaining({ protocols: ['https'] }),
          raw: expect.objectContaining({ protocol: 'https', port: 443 }),
        }),
        expect.objectContaining({
          source: 'cdp',
          quality: 'medium',
          mergeFields: expect.objectContaining({ name: 'Remote I/O', protocols: ['cdp'] }),
          raw: expect.objectContaining({ protocol: 'cdp', version: 2 }),
        }),
      ]),
    })
    expect(imported.assets.find(({ identity }) => identity?.scope === 'chassis')).toMatchObject({
      identity: { authority: 'entity-mib', scope: 'chassis', serial: 'SNMP-ROOT' },
    })
    expect(imported.assets.find(({ identity }) => identity?.scope === 'module')).toMatchObject({
      identity: { authority: 'entity-mib', scope: 'module', serial: 'SNMP-MODULE' },
    })
    expect(imported.assets.some(({ serialNumber }) => serialNumber === 'PNIO-SUBMODULE')).toBe(
      false,
    )
    expect(imported.links).toHaveLength(2)
    expect(imported.links).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          source: 'cdp',
          remote: { macAddress: '02:10:00:00:00:02', portId: 'GigabitEthernet1/1' },
        }),
      ]),
    )
    expect(imported.unresolved).toHaveLength(1)
    expect(() => parseOTserverOtter(invalidJSON)).toThrow('metadata are required')
  })

  it('validates scanner files and rejects exported credentials', () => {
    const file = exportFile(randomMAC(), randomMAC())
    expect(parseOTserverOtter(JSON.stringify(file)).assets).toHaveLength(2)
    expect(
      parseOTserverOtter(JSON.stringify(file)).assets[0].observations?.map(
        ({ fields, quality, source }) => [source, quality, fields.protocols],
      ),
    ).toEqual([
      ['arp', 'medium', ['other']],
      ['netbios', 'medium', ['netbios']],
      ['profinet-dcp', 'high', ['profinet']],
      ['niagara-fox', 'medium', ['niagara-fox']],
      ['opc-ua', 'medium', ['opc-ua']],
      ['dnp3', 'medium', ['dnp3']],
      ['iec61850', 'medium', ['iec61850']],
      ['modbus-tcp', 'medium', ['modbus-tcp']],
    ])
    expect(() => parseOTserverOtter(JSON.stringify({ ...file, schemaVersion: 1 }))).toThrow(
      'schemaVersion 2',
    )
    expect(() => parseOTserverOtter(JSON.stringify({ ...file, community: 'public' }))).toThrow(
      'secret-like field',
    )
  })

  it('imports DPWS observations onto existing asset fields and retains unmapped metadata in raw evidence', () => {
    const mac = randomMAC()
    const file = exportFile(mac, randomMAC())
    const dpwsObservation = {
      source: 'dpws',
      observedAt: '2026-12-23T08:00:00Z',
      ipAddress: '192.0.2.40',
      macAddress: mac,
      fields: {
        name: 'M580-LINE1',
        vendor: 'Schneider Electric',
        model: 'Modicon M580',
        catalogNumber: 'BMEP582040',
        firmwareVersion: '4.10',
        serialNumber: 'SE-M580-001234',
        protocols: ['dpws'],
        status: 'online',
      },
      raw: {
        protocol: 'dpws',
        dpwsVersion: '1.1',
        wsDiscovery: {
          version: '1.1',
          endpointReference: 'urn:uuid:11112222-3333-4444-5555-666677778888',
          deviceUuid: '11112222-3333-4444-5555-666677778888',
          types: ['dpws:Device'],
          scopes: ['http://se.com/line1'],
          xAddrs: ['http://192.0.2.40:5357/dpws/device'],
          metadataVersion: '7',
          resolvedViaResolve: false,
        },
        thisModel: {
          manufacturer: 'Schneider Electric',
          manufacturerUrl: 'https://www.se.com',
          modelName: 'Modicon M580',
          modelNumber: 'BMEP582040',
          modelUrl: 'https://www.se.com/product/BMEP582040',
          presentationUrl: 'http://192.0.2.40/',
          extensions: {},
        },
        thisDevice: {
          friendlyName: 'M580-LINE1',
          firmwareVersion: '4.10',
          serialNumber: 'SE-M580-001234',
          extensions: {},
        },
        relationship: {
          hostedServices: [
            {
              serviceId: 'urn:se:service:diagnostics',
              types: ['se:DiagnosticsService'],
              endpointReferences: ['http://192.0.2.40:5357/diag'],
            },
          ],
        },
        listeners: [
          { address: '192.0.2.40', transport: 'udp', port: 3702, route: [] },
          { address: '192.0.2.40', transport: 'tcp', port: 5357, route: [] },
        ],
        serialClaim: {
          scope: 'device',
          issuer: 'Schneider Electric',
          original: 'SE-M580-001234',
          encoding: 'protocol-text',
          normalizationVersion: 1,
        },
      },
      warnings: [],
    }
    const imported = parseOTserverOtter(
      JSON.stringify({
        ...file,
        devices: [
          {
            ...file.devices[0],
            ipAddresses: ['192.0.2.40'],
            observations: [dpwsObservation],
          },
        ],
      }),
    )
    expect(imported.assets).toHaveLength(1)
    const asset = imported.assets[0]
    expect(asset).toMatchObject({
      macAddress: mac,
      name: 'M580-LINE1',
      vendor: 'Schneider Electric',
      model: 'Modicon M580',
      catalogNumber: 'BMEP582040',
      firmwareVersion: '4.10',
      serialNumber: 'SE-M580-001234',
      protocols: ['dpws'],
      status: 'online',
    })
    expect(asset.identity).toBeUndefined()
    // When SNMP already provides an interface key, DPWS EPR is preserved as a companion endpoint anchor.
    expect(asset.endpoints).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          macAddress: mac,
          interfaceKey: 'ifIndex:1',
          source: 'snmp',
        }),
        expect.objectContaining({
          interfaceKey: 'dpws:urn:uuid:11112222-3333-4444-5555-666677778888',
          source: 'dpws',
          addresses: [],
        }),
      ]),
    )
    // Without SNMP interfaces, DPWS EPR becomes the primary MAC endpoint's interfaceKey directly.
    const dpwsOnly = parseOTserverOtter(
      JSON.stringify({
        ...file,
        devices: [
          {
            ...file.devices[0],
            interfaces: [],
            ipAddresses: ['192.0.2.40'],
            observations: [dpwsObservation],
          },
        ],
      }),
    )
    expect(dpwsOnly.assets[0].endpoints).toEqual([
      expect.objectContaining({
        macAddress: mac,
        interfaceKey: 'dpws:urn:uuid:11112222-3333-4444-5555-666677778888',
        source: 'dpws',
        addresses: [{ address: '192.0.2.40' }],
      }),
    ])
    expect(asset.observations?.[0]).toMatchObject({
      source: 'dpws',
      quality: 'high',
    })
    expect(asset.services).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          address: '192.0.2.40',
          transport: 'udp',
          port: 3702,
          protocol: 'dpws',
        }),
        expect.objectContaining({
          address: '192.0.2.40',
          transport: 'tcp',
          port: 5357,
          protocol: 'dpws',
        }),
      ]),
    )

    // MAC-less DPWS in unresolved with valid EPR promotes using EndpointReference as endpoint identity;
    // placeholder/missing EPR remains unresolved.
    const maclessImported = parseOTserverOtter(
      JSON.stringify({
        ...file,
        devices: [],
        unresolved: [
          {
            source: 'dpws',
            observedAt: '2026-12-23T08:00:00Z',
            ipAddress: '192.0.2.41',
            fields: {
              name: 'M580-ROUTED',
              vendor: 'Schneider Electric',
              model: 'Modicon M580',
              catalogNumber: 'BMEP582040',
              protocols: ['dpws'],
              status: 'online',
            },
            raw: {
              protocol: 'dpws',
              subject: { kind: 'endpoint', ipAddress: '192.0.2.41' },
              wsDiscovery: {
                endpointReference: 'urn:uuid:33333333-4444-5555-6666-777777777777',
              },
              listeners: [
                { address: '192.0.2.41', transport: 'udp', port: 3702, route: [] },
                { address: '192.0.2.41', transport: 'tcp', port: 5357, route: [] },
              ],
            },
            warnings: [],
          },
          {
            source: 'dpws',
            observedAt: '2026-12-23T08:00:00Z',
            ipAddress: '192.0.2.42',
            fields: { name: 'NO-EPR', protocols: ['dpws'] },
            raw: {
              protocol: 'dpws',
              wsDiscovery: {
                endpointReference: 'urn:uuid:00000000-0000-0000-0000-000000000000',
              },
            },
            warnings: [],
          },
          {
            source: 'dpws',
            observedAt: '2026-12-23T08:00:00Z',
            fields: {
              ipAddress: '192.0.2.43',
              model: 'Modicon M340',
              protocols: ['dpws'],
            },
            raw: {
              protocol: 'dpws',
              wsDiscovery: {
                endpointReference: 'urn:uuid:44444444-4444-5555-6666-777777777777',
              },
            },
            warnings: [],
          },
          {
            source: 'dpws',
            observedAt: '2026-12-23T08:00:00Z',
            fields: {
              catalogNumber: 'BMXP342020',
              protocols: ['dpws'],
            },
            raw: {
              protocol: 'dpws',
              subject: { kind: 'endpoint', ipAddress: '192.0.2.44' },
              wsDiscovery: {
                endpointReference: 'urn:uuid:55555555-4444-5555-6666-777777777777',
              },
            },
            warnings: [],
          },
          {
            source: 'dpws',
            observedAt: '2026-12-23T08:00:00Z',
            ipAddress: 'not-an-ip',
            fields: {
              protocols: ['dpws'],
            },
            raw: {
              protocol: 'dpws',
              wsDiscovery: {
                endpointReference: 'urn:uuid:66666666-4444-5555-6666-777777777777',
              },
            },
            warnings: [],
          },
          {
            source: 'dpws',
            observedAt: '2026-12-23T08:00:00Z',
            ipAddress: '192.0.2.45',
            fields: { name: 'SUBJECT-MISMATCH', protocols: ['dpws'] },
            raw: {
              protocol: 'dpws',
              subject: { kind: 'endpoint', ipAddress: '192.0.2.99' },
              wsDiscovery: {
                endpointReference: 'urn:uuid:77777777-4444-5555-6666-777777777777',
              },
            },
            warnings: [],
          },
        ],
      }),
    )
    expect(maclessImported.assets).toHaveLength(4)
    expect(maclessImported.unresolved).toHaveLength(2)
    expect(maclessImported.assets[0]).toMatchObject({
      name: 'M580-ROUTED',
      vendor: 'Schneider Electric',
      model: 'Modicon M580',
      catalogNumber: 'BMEP582040',
      ipAddress: '192.0.2.41',
      endpoints: [
        {
          interfaceKey: 'dpws:urn:uuid:33333333-4444-5555-6666-777777777777',
          addresses: [{ address: '192.0.2.41' }],
          source: 'dpws',
        },
      ],
    })
    expect(maclessImported.assets[0].macAddress).toBeUndefined()
    expect(maclessImported.assets[0].identity).toBeUndefined()
    expect(maclessImported.assets[1]).toMatchObject({
      name: 'Modicon M340',
      ipAddress: '192.0.2.43',
      endpoints: [
        {
          interfaceKey: 'dpws:urn:uuid:44444444-4444-5555-6666-777777777777',
          addresses: [{ address: '192.0.2.43' }],
          source: 'dpws',
        },
      ],
    })
    expect(maclessImported.assets[2]).toMatchObject({
      name: 'BMXP342020',
      ipAddress: '192.0.2.44',
      endpoints: [
        {
          interfaceKey: 'dpws:urn:uuid:55555555-4444-5555-6666-777777777777',
          addresses: [{ address: '192.0.2.44' }],
          source: 'dpws',
        },
      ],
    })
    expect(maclessImported.assets[3]).toMatchObject({
      name: 'dpws:urn:uuid:66666666-4444-5555-6666-777777777777',
      endpoints: [
        {
          interfaceKey: 'dpws:urn:uuid:66666666-4444-5555-6666-777777777777',
          addresses: [],
          source: 'dpws',
        },
      ],
    })
  })

  it('imports mDNS / DNS-SD into existing asset fields, protocols, and service bindings without promoting identity', async () => {
    const mac = randomMAC()
    const file = exportFile(mac, randomMAC())
    const mdnsObservation = {
      source: 'mdns',
      observedAt: '2026-12-23T15:00:00Z',
      ipAddress: '192.0.2.28',
      macAddress: mac,
      fields: {
        hostname: 'edge-gw-lab.local',
        name: 'edge-gw-lab',
        vendor: 'Acme Industrial',
        model: 'EdgeGW-200',
        partNumber: 'EGW200-01',
        firmwareVersion: '3.2.1',
        softwareVersion: '1.4.0',
        operatingSystem: 'Linux 6.1',
        serialNumber: 'EGW-MDNS-0028',
        protocols: ['http', 'mdns', 'mqtt', 'opc-ua', 'ssh'],
        status: 'online',
      },
      raw: {
        protocol: 'mdns',
        responderIp: '192.0.2.28',
        discoveryMechanism: 'multicast-browse',
        hostnames: ['edge-gw-lab.local'],
        ipv4Addresses: ['192.0.2.28'],
        ipv6Addresses: ['fe80::28'],
        serviceTypes: [
          '_http._tcp.local',
          '_mqtt._tcp.local',
          '_opcua-tcp._tcp.local',
          '_ssh._tcp.local',
        ],
        services: [
          {
            instanceName: 'Edge Gateway OPC UA',
            serviceType: '_opcua-tcp._tcp.local',
            protocol: 'opc-ua',
            transport: 'tcp',
            port: 4840,
            target: 'edge-gw-lab.local',
            path: '/UA/EdgeLab',
            capabilities: ['LDS', 'DA'],
            txt: {
              mfg: 'Acme Industrial',
              model: 'EdgeGW-200',
              pn: 'EGW200-01',
              fw: '3.2.1',
              ver: '1.4.0',
              os: 'Linux 6.1',
              sn: 'EGW-MDNS-0028',
              path: '/UA/EdgeLab',
              caps: 'LDS,DA',
              auth: 'none',
            },
          },
        ],
        listeners: [
          { address: '192.0.2.28', transport: 'udp', port: 5353, protocol: 'mdns', route: [] },
          {
            address: '192.0.2.28',
            transport: 'tcp',
            port: 4840,
            protocol: 'opc-ua',
            route: '/UA/EdgeLab',
          },
          { address: '192.0.2.28', transport: 'tcp', port: 8080, protocol: 'http', route: '/ui' },
          { address: '192.0.2.28', transport: 'tcp', port: 22, protocol: 'ssh', route: [] },
          { address: '192.0.2.28', transport: 'tcp', port: 1883, protocol: 'mqtt', route: [] },
        ],
        serialClaim: {
          scope: 'device',
          issuer: 'Spoofed',
          original: 'SHOULD-BE-IGNORED',
          encoding: 'protocol-text',
          normalizationVersion: 1,
        },
      },
      warnings: [],
    }

    const parsed = parseOTserverOtter(
      JSON.stringify({
        ...file,
        devices: [
          {
            ...file.devices[0],
            interfaces: [],
            ipAddresses: ['192.0.2.28'],
            ports: [
              { key: 'udp:5353', source: 'mdns' },
              { key: 'tcp:4840', source: 'mdns' },
              { key: 'tcp:8080', source: 'mdns' },
              { key: 'tcp:22', source: 'mdns' },
              { key: 'tcp:1883', source: 'mdns' },
            ],
            observations: [mdnsObservation],
          },
        ],
        unresolved: [
          {
            source: 'mdns',
            observedAt: '2026-12-23T15:00:00Z',
            ipAddress: '192.0.2.29',
            fields: {
              hostname: 'routed-mdns.local',
              name: 'routed-mdns',
              protocols: ['mdns', 'coap'],
              status: 'online',
            },
            raw: {
              protocol: 'mdns',
              subject: { kind: 'endpoint', ipAddress: '192.0.2.29' },
              listeners: [
                {
                  address: '192.0.2.29',
                  transport: 'udp',
                  port: 5353,
                  protocol: 'mdns',
                  route: [],
                },
                {
                  address: '192.0.2.29',
                  transport: 'udp',
                  port: 5683,
                  protocol: 'coap',
                  route: [],
                },
              ],
            },
            warnings: [],
          },
        ],
      }),
    )

    expect(parsed.assets).toHaveLength(1)
    expect(parsed.unresolved).toHaveLength(1)
    const importedAsset = parsed.assets[0]
    expect(importedAsset).toMatchObject({
      hostname: 'edge-gw-lab.local',
      name: 'edge-gw-lab',
      vendor: 'Acme Industrial',
      model: 'EdgeGW-200',
      partNumber: 'EGW200-01',
      firmwareVersion: '3.2.1',
      softwareVersion: '1.4.0',
      operatingSystem: 'Linux 6.1',
      serialNumber: 'EGW-MDNS-0028',
      protocols: ['http', 'mdns', 'mqtt', 'opc-ua', 'ssh'],
    })
    expect(importedAsset.identity).toBeUndefined()
    expect(importedAsset.observations?.[0]).toMatchObject({ source: 'mdns', quality: 'low' })
    expect(importedAsset.services).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          address: '192.0.2.28',
          transport: 'udp',
          port: 5353,
          protocol: 'mdns',
          source: 'mdns',
        }),
        expect.objectContaining({
          address: '192.0.2.28',
          transport: 'tcp',
          port: 4840,
          protocol: 'opc-ua',
          route: '/UA/EdgeLab',
          source: 'mdns',
        }),
        expect.objectContaining({
          address: '192.0.2.28',
          transport: 'tcp',
          port: 8080,
          protocol: 'http',
          route: '/ui',
          source: 'mdns',
        }),
        expect.objectContaining({
          address: '192.0.2.28',
          transport: 'tcp',
          port: 22,
          protocol: 'ssh',
          source: 'mdns',
        }),
        expect.objectContaining({
          address: '192.0.2.28',
          transport: 'tcp',
          port: 1883,
          protocol: 'mqtt',
          source: 'mdns',
        }),
      ]),
    )
    expect(importedAsset.services).toHaveLength(5)

    // Verify end-to-end persistence: mDNS populates fitting fields & ServiceBindings,
    // and yields to higher-quality protocols while combining discovered protocols.
    const payload = await getPayload({ config })
    const admin = await payload.create({
      collection: 'users',
      data: {
        email: `mdns-import-${randomUUID()}@example.test`,
        name: 'mDNS import admin',
        password: randomUUID(),
        role: (await ensureAdminRole(payload)).id,
      },
    })
    const site = await payload.create({
      collection: 'sites',
      data: { name: `mDNS site ${randomUUID()}`, type: await siteTypeID(payload) },
      overrideAccess: false,
      user: admin,
    })
    const importIDs: string[] = []
    const uploadScan = async (doc: unknown, filename: string) => {
      const data = Buffer.from(JSON.stringify(doc), 'utf8')
      const created = await payload.create({
        collection: 'asset-imports',
        data: {
          site: site.id,
          source: 'otserver-otter',
          sourceVersion: '0.21.0',
          status: 'pending',
        },
        file: {
          data,
          mimetype: 'application/json',
          name: filename,
          size: data.length,
        },
        overrideAccess: false,
        user: admin,
      })
      importIDs.push(created.id)
      return created
    }

    try {
      const firstUpload = await uploadScan(
        {
          ...file,
          devices: [
            {
              ...file.devices[0],
              interfaces: [],
              ipAddresses: ['192.0.2.28'],
              ports: [
                { key: 'udp:5353', source: 'mdns' },
                { key: 'tcp:4840', source: 'mdns' },
                { key: 'tcp:8080', source: 'mdns' },
                { key: 'tcp:22', source: 'mdns' },
                { key: 'tcp:1883', source: 'mdns' },
              ],
              observations: [mdnsObservation],
            },
          ],
        },
        `mdns-1-${randomUUID()}.json`,
      )
      expect(firstUpload.status).toBe('completed')
      const found = await payload.find({
        collection: 'assets',
        where: { and: [{ site: { equals: site.id } }, { macAddress: { equals: mac } }] },
        overrideAccess: true,
      })
      expect(found.totalDocs).toBe(1)
      const assetDoc = found.docs[0]
      expect(assetDoc).toMatchObject({
        hostname: 'edge-gw-lab.local',
        name: 'edge-gw-lab',
        vendor: 'Acme Industrial',
        model: 'EdgeGW-200',
        partNumber: 'EGW200-01',
        firmwareVersion: '3.2.1',
        softwareVersion: '1.4.0',
        operatingSystem: 'Linux 6.1',
        serialNumber: 'EGW-MDNS-0028',
      })
      expect(new Set(assetDoc.protocols)).toEqual(
        new Set(['http', 'mdns', 'mqtt', 'opc-ua', 'ssh']),
      )
      const bindings = await payload.find({
        collection: 'service-bindings',
        depth: 0,
        where: { asset: { equals: assetDoc.id } },
        overrideAccess: true,
      })
      expect(
        bindings.docs.map(({ transport, port, protocol, route, source }) => ({
          transport,
          port,
          protocol,
          route: route ?? undefined,
          source,
        })),
      ).toEqual(
        expect.arrayContaining([
          { transport: 'udp', port: 5353, protocol: 'mdns', route: undefined, source: 'mdns' },
          {
            transport: 'tcp',
            port: 4840,
            protocol: 'opc-ua',
            route: '/UA/EdgeLab',
            source: 'mdns',
          },
          { transport: 'tcp', port: 8080, protocol: 'http', route: '/ui', source: 'mdns' },
          { transport: 'tcp', port: 22, protocol: 'ssh', route: undefined, source: 'mdns' },
          { transport: 'tcp', port: 1883, protocol: 'mqtt', route: undefined, source: 'mdns' },
        ]),
      )

      // A higher-quality PROFINET DCP observation overwrites spoofable low-quality mDNS fields
      // while preserving combined protocols and untouched fields.
      const secondUpload = await uploadScan(
        {
          ...file,
          scan: { ...file.scan, id: randomUUID() },
          devices: [
            {
              ...file.devices[0],
              interfaces: [],
              ipAddresses: ['192.0.2.28'],
              ports: [{ key: 'udp:5353', source: 'mdns' }],
              observations: [
                {
                  source: 'profinet-dcp',
                  observedAt: '2026-12-23T15:05:00Z',
                  ipAddress: '192.0.2.28',
                  macAddress: mac,
                  fields: {
                    name: 'authoritative-plc',
                    vendor: 'Siemens AG',
                    model: 'S7-1500',
                    firmwareVersion: '4.0.0',
                    protocols: ['profinet'],
                    status: 'online',
                  },
                  raw: {},
                  warnings: [],
                },
                {
                  ...mdnsObservation,
                  observedAt: '2026-12-23T15:05:01Z',
                  fields: {
                    ...mdnsObservation.fields,
                    vendor: 'Spoofed Vendor',
                    firmwareVersion: '9.9.9',
                    protocols: ['mdns', 'rtsp'],
                  },
                },
              ],
            },
          ],
        },
        `mdns-2-${randomUUID()}.json`,
      )
      expect(secondUpload.status).toBe('completed')
      const refreshed = await payload.findByID({
        collection: 'assets',
        id: assetDoc.id,
        overrideAccess: true,
      })
      expect(refreshed.name).toBe('authoritative-plc')
      expect(refreshed.vendor).toBe('Siemens AG')
      expect(refreshed.firmwareVersion).toBe('4.0.0')
      expect(new Set(refreshed.protocols)).toEqual(
        new Set(['http', 'mdns', 'mqtt', 'opc-ua', 'profinet', 'rtsp', 'ssh']),
      )
    } finally {
      for (const id of importIDs) {
        await payload.delete({
          collection: 'asset-observations',
          overrideAccess: true,
          where: { import: { equals: id } },
        })
        await payload.delete({ collection: 'asset-imports', id })
      }
      const createdAssets = await payload.find({
        collection: 'assets',
        depth: 0,
        pagination: false,
        where: { site: { equals: site.id } },
      })
      for (const asset of createdAssets.docs)
        await payload.delete({ collection: 'assets', id: asset.id })
      await payload.delete({ collection: 'sites', id: site.id })
      await payload.delete({ collection: 'users', id: admin.id })
    }
  })

  it('imports MELSEC observations as scoped protocol evidence without promoting identity', () => {
    const file = exportFile(randomMAC(), randomMAC())
    const fields = { vendor: 'Mitsubishi Electric', model: 'R08CPU', protocols: ['s7'] }
    const raw = { protocol: 'melsec', modelCode: '4801', family: 'MELSEC iQ-R' }
    const melsec = {
      source: 'melsec',
      observedAt: '2026-08-10T10:00:29Z',
      fields,
      raw,
      warnings: [],
    }
    const imported = parseOTserverOtter(
      JSON.stringify({
        ...file,
        devices: [{ ...file.devices[0], observations: [melsec] }],
      }),
    )
    const observation = imported.assets[0].observations?.at(-1)
    expect(observation).toMatchObject({
      source: 'melsec',
      quality: 'high',
      fields: { ...fields, protocols: ['s7', 'melsec'] },
      raw,
    })
    expect(observation?.mergeFields).toEqual({
      macAddress: file.devices[0].macAddress,
      protocols: ['melsec'],
    })
    expect(imported.assets[0].identity).toBeUndefined()

    const minimalMelsec = {
      source: 'melsec',
      observedAt: '2026-08-10T10:00:30Z',
      fields: { vendor: 'Mitsubishi Electric' },
      raw: { protocol: 'melsec', modelScope: 'destination-module' },
      warnings: [],
    }
    const minimalImported = parseOTserverOtter(
      JSON.stringify({
        ...file,
        devices: [{ ...file.devices[0], observations: [minimalMelsec] }],
      }),
    )
    const minimalObservation = minimalImported.assets[0].observations?.at(-1)
    expect(minimalObservation).toMatchObject({
      source: 'melsec',
      quality: 'high',
      fields: { vendor: 'Mitsubishi Electric', protocols: ['melsec'] },
    })
    expect(minimalObservation?.fields).not.toHaveProperty('destinationModule')
  })

  it('shares secret-field filtering with scanner export validation and auditing', async () => {
    const keys = JSON.parse(
      await readFile(
        new URL(
          '../../otserver-otter/contracts/otserver-scan-v2-secret-keys.json',
          import.meta.url,
        ),
        'utf8',
      ),
    ) as { secret: string[]; ordinary: string[] }
    const file = mutableExport(randomMAC(), randomMAC())
    const raw = file.devices[0].observations![0].raw as Record<string, unknown>
    for (const [kind, names] of Object.entries(keys)) {
      for (const name of names) {
        raw.nested = [{ [name]: 'sample' }]
        const parse = () => parseOTserverOtter(JSON.stringify(file))
        if (kind === 'secret') {
          expect(parse, name).toThrow(/secret-like field/)
          expect(getAuditChanges({}, raw).nested.after).toEqual([{ [name]: '[REDACTED]' }])
        } else {
          expect(parse, name).not.toThrow()
        }
      }
    }
  })

  it('imports Beckhoff ADS and legacy unknown HTTP observations with their source quality', () => {
    const file = mutableExport(randomMAC(), randomMAC())
    file.devices[0].observations = [
      {
        source: 'beckhoff-ads',
        observedAt: '2026-08-10T10:00:00Z',
        fields: { protocols: ['beckhoff-ads'] },
        raw: { protocol: 'beckhoff-ads' },
        warnings: [],
      },
      {
        source: 'unknown',
        observedAt: '2026-08-10T10:00:01Z',
        fields: { protocols: ['http', 'https'] },
        raw: { protocol: 'http' },
        warnings: [],
      },
    ]
    file.links = []

    expect(parseOTserverOtter(JSON.stringify(file)).assets[0].observations).toMatchObject([
      { quality: 'high', source: 'beckhoff-ads', mergeFields: { protocols: ['beckhoff-ads'] } },
      { quality: 'low', source: 'unknown', mergeFields: { protocols: ['http', 'https'] } },
    ])
  })

  it('keeps unsupported topology link sources as unknown', () => {
    const file = mutableExport(randomMAC(), randomMAC())
    file.links[0].source = 'unsupported'

    expect(parseOTserverOtter(JSON.stringify(file)).links).toMatchObject([{ source: 'unknown' }])
  })

  it('imports v0.6 raw inventory details and every observation field', () => {
    const localMAC = randomMAC()
    const alternateMAC = randomMAC()
    const file = mutableExport(localMAC, randomMAC())
    file.devices = [
      {
        interfaces: [],
        ipAddresses: ['192.0.2.10'],
        macAddress: localMAC,
        macAddresses: [localMAC, alternateMAC],
        observations: [
          {
            fields: {
              customProtocolData: { profile: 'real-world-v0.6' },
              ipAddress: '192.0.2.10',
              status: 'online',
            },
            observedAt: '2026-08-10T10:00:00Z',
            raw: {
              '1.3.6.1.4.1.4329.6.3.2.1.1.2.0': '6GK5 636-2GS00-2AC2',
              '1.3.6.1.4.1.4329.6.3.2.1.1.4.0': '1',
              physicalEntities: [
                {
                  description: 'Network Element',
                  firmwareRevision: 'V03.02.00.00_42.01.00',
                  manufacturer: 'Siemens',
                  name: 'SCALANCE SC636-2C',
                  parentRef: null,
                  serialClaim: { issuer: 'Siemens', original: 'VPR8144075' },
                },
              ],
            },
            source: 'snmp',
            warnings: [],
          },
        ],
        ports: [],
      },
    ]
    file.links = []

    const asset = parseOTserverOtter(JSON.stringify(file)).assets[0]
    expect(asset).toMatchObject({
      catalogNumber: '6GK5 636-2GS00-2AC2',
      description: 'Network Element',
      firmwareVersion: 'V03.02.00.00_42.01.00',
      hardwareVersion: '1',
      model: 'SCALANCE SC636-2C',
      name: 'SCALANCE SC636-2C',
      serialNumber: 'VPR8144075',
      vendor: 'Siemens',
    })
    expect(asset.endpoints).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ macAddress: localMAC }),
        expect.objectContaining({ macAddress: alternateMAC }),
      ]),
    )
    expect(asset.observations?.[0]).toMatchObject({
      fields: { customProtocolData: { profile: 'real-world-v0.6' } },
      mergeFields: {
        catalogNumber: '6GK5 636-2GS00-2AC2',
        hardwareVersion: '1',
        serialNumber: 'VPR8144075',
      },
    })
  })

  it('preserves live IO-Link component evidence without creating physical identity', () => {
    const localMAC = randomMAC()
    const file = mutableExport(localMAC, randomMAC())
    file.devices = [
      {
        interfaces: [],
        ipAddresses: ['192.0.2.10'],
        macAddress: localMAC,
        macAddresses: [localMAC],
        observations: [
          {
            fields: { macAddress: localMAC, protocols: ['profinet', 'profinet-pnio'] },
            observedAt: '2026-11-21T10:00:00Z',
            raw: {
              observationId: 'a82e3b66-0ff7-46c3-b1b0-5e2b63db33e8',
              subject: { kind: 'device', macAddress: localMAC },
              physicalEntities: [
                {
                  ref: 'pnio:19969:1:1:port:1',
                  parentRef: 'pnio:19969:1:1',
                  parentPosition: 1,
                  class: 'unknown',
                  componentType: 'io-link-device',
                  ioLinkVendorId: 26,
                  ioLinkDeviceId: 8389011,
                  portStatus: 'operate',
                },
              ],
            },
            source: 'profinet-dcp',
            warnings: [],
          },
        ],
        ports: [],
      },
    ]
    file.links = []

    const result = parseOTserverOtter(JSON.stringify(file))
    expect(result.assets).toHaveLength(1)
    expect(result.assets[0].identity).toBeUndefined()
    expect(result.assets[0].observations?.[0]?.raw).toMatchObject({
      physicalEntities: [
        {
          componentType: 'io-link-device',
          ioLinkVendorId: 26,
          ioLinkDeviceId: 8389011,
          portStatus: 'operate',
        },
      ],
    })
  })

  it('enriches Siemens assets from device descriptions and LLDP neighbor details', () => {
    const localMAC = randomMAC()
    const switchMAC = randomMAC()
    const hmiMAC = randomMAC()
    const file = mutableExport(localMAC, switchMAC)
    file.devices = [
      {
        interfaces: [],
        ipAddresses: ['192.0.2.10'],
        macAddress: localMAC,
        macAddresses: [localMAC],
        observations: [
          {
            fields: {
              description:
                'Siemens, SIMATIC NET, SCALANCE X208, 6GK5 208-0BA10-2AA3, HW: 6, FW: V4.05',
            },
            observedAt: '2026-08-10T10:00:00Z',
            raw: {},
            source: 'snmp',
            warnings: [],
          },
        ],
        ports: [],
      },
      {
        interfaces: [],
        ipAddresses: ['192.0.2.11'],
        macAddress: switchMAC,
        macAddresses: [switchMAC],
        observations: [
          {
            fields: { model: 'SCALANCE S-600', protocols: ['profinet'], vendor: 'SIEMENS AG' },
            observedAt: '2026-08-10T10:00:01Z',
            raw: {},
            source: 'profinet-dcp',
            warnings: [],
          },
        ],
        ports: [],
      },
      {
        interfaces: [],
        ipAddresses: ['192.0.2.12'],
        macAddress: hmiMAC,
        macAddresses: [hmiMAC],
        observations: [
          {
            fields: { model: 'TP1200 Comfort', protocols: ['profinet'], vendor: 'SIEMENS AG' },
            observedAt: '2026-08-10T10:00:02Z',
            raw: {},
            source: 'profinet-dcp',
            warnings: [],
          },
        ],
        ports: [],
      },
    ]
    file.links = [
      {
        local: { macAddress: localMAC },
        observedAt: '2026-08-10T10:00:30Z',
        raw: {
          remoteSystemDescription:
            'Siemens, SIMATIC NET, SCALANCE SC636-2C, 6GK5 636-2GS00-2AC2, HW: Version 1, FW: Version V03.01.01, SVPTD397464',
        },
        remote: { macAddress: switchMAC },
        source: 'lldp',
      },
      {
        local: { macAddress: localMAC },
        observedAt: '2026-08-10T10:00:31Z',
        raw: {
          remoteSystemDescription:
            'Siemens, SIMATIC HMI, TP1200 Comfort, 6AV2 124-0MC01-0AX0, HW: 0, SW: V 17 0 0',
        },
        remote: { macAddress: hmiMAC },
        source: 'lldp',
      },
    ]

    const assets = parseOTserverOtter(JSON.stringify(file)).assets
    expect(assets.find(({ macAddress }) => macAddress === localMAC)).toMatchObject({
      firmwareVersion: 'V4.05',
      hardwareVersion: '6',
      model: 'SCALANCE X208',
      orderNumber: '6GK5 208-0BA10-2AA3',
      productFamily: 'SIMATIC NET',
      vendor: 'Siemens',
    })
    expect(assets.find(({ macAddress }) => macAddress === switchMAC)).toMatchObject({
      firmwareVersion: 'V03.01.01',
      hardwareVersion: '1',
      model: 'SCALANCE SC636-2C',
      orderNumber: '6GK5 636-2GS00-2AC2',
      productFamily: 'SIMATIC NET',
      vendor: 'Siemens',
      observations: expect.arrayContaining([
        expect.objectContaining({
          mergeFields: expect.objectContaining({ orderNumber: '6GK5 636-2GS00-2AC2' }),
          quality: 'medium',
          source: 'lldp',
        }),
      ]),
    })
    expect(assets.find(({ macAddress }) => macAddress === hmiMAC)).toMatchObject({
      hardwareVersion: '0',
      model: 'TP1200 Comfort',
      orderNumber: '6AV2 124-0MC01-0AX0',
      productFamily: 'SIMATIC HMI',
      softwareVersion: 'V 17 0 0',
    })
  })

  it('parses Siemens descriptions without order numbers', () => {
    const localMAC = randomMAC()
    const switchMAC = randomMAC()
    const file = mutableExport(localMAC, switchMAC)
    file.devices = [
      {
        interfaces: [],
        ipAddresses: ['192.0.2.10'],
        macAddress: switchMAC,
        macAddresses: [switchMAC],
        observations: [
          {
            fields: {},
            observedAt: '2026-08-10T10:00:00Z',
            raw: {},
            source: 'lldp',
            warnings: [],
          },
        ],
        ports: [],
      },
    ]
    file.links = [
      {
        local: { macAddress: localMAC },
        observedAt: '2026-08-10T10:00:30Z',
        raw: {
          remoteSystemDescription: 'Siemens, SIMATIC NET, SCALANCE X208, HW: 6, FW: V4.05',
        },
        remote: { macAddress: switchMAC },
        source: 'lldp',
      },
    ]

    const asset = parseOTserverOtter(JSON.stringify(file)).assets.find(
      ({ macAddress }) => macAddress === switchMAC,
    )
    expect(asset).toMatchObject({
      firmwareVersion: 'V4.05',
      hardwareVersion: '6',
      model: 'SCALANCE X208',
      productFamily: 'SIMATIC NET',
      vendor: 'Siemens',
    })
    expect(asset?.orderNumber).toBeUndefined()
  })

  it('parses every device description example from the sample Otter scan', () => {
    const localMAC = randomMAC()
    const x208MAC = randomMAC()
    const sc636MAC = randomMAC()
    const s7MAC = randomMAC()
    const hmiMAC = randomMAC()
    const ruckusMAC = randomMAC()
    const unknownMAC = randomMAC()
    const file = mutableExport(localMAC, x208MAC)
    file.devices = [
      {
        interfaces: [],
        ipAddresses: ['192.0.2.20'],
        macAddress: x208MAC,
        macAddresses: [x208MAC],
        observations: [
          {
            fields: {
              description:
                'Siemens, SIMATIC NET, SCALANCE X208, 6GK5 208-0BA10-2AA3, HW: 6, FW: V4.05',
            },
            observedAt: '2026-11-12T23:01:57Z',
            raw: {},
            source: 'snmp',
            warnings: [],
          },
        ],
        ports: [],
      },
      {
        interfaces: [],
        ipAddresses: ['192.0.2.21'],
        macAddress: sc636MAC,
        macAddresses: [sc636MAC],
        observations: [
          {
            fields: { model: 'SCALANCE SC636-2C', protocols: ['profinet'], vendor: 'SIEMENS AG' },
            observedAt: '2026-11-12T23:01:57Z',
            raw: {},
            source: 'profinet-dcp',
            warnings: [],
          },
        ],
        ports: [],
      },
      {
        interfaces: [],
        ipAddresses: ['192.0.2.22'],
        macAddress: s7MAC,
        macAddresses: [s7MAC],
        observations: [
          {
            fields: { model: 'CPU 1513F-1 PN', protocols: ['profinet'], vendor: 'SIEMENS AG' },
            observedAt: '2026-11-12T23:01:57Z',
            raw: {},
            source: 'profinet-dcp',
            warnings: [],
          },
        ],
        ports: [],
      },
      {
        interfaces: [],
        ipAddresses: ['192.0.2.23'],
        macAddress: hmiMAC,
        macAddresses: [hmiMAC],
        observations: [
          {
            fields: { model: 'TP1200 Comfort', protocols: ['profinet'], vendor: 'SIEMENS AG' },
            observedAt: '2026-11-12T23:01:57Z',
            raw: {},
            source: 'profinet-dcp',
            warnings: [],
          },
        ],
        ports: [],
      },
      {
        interfaces: [],
        ipAddresses: ['192.0.2.24'],
        macAddress: ruckusMAC,
        macAddresses: [ruckusMAC],
        observations: [
          {
            fields: {
              description:
                'Ruckus Wireless, Inc. ICX7150-24-POE, IronWare Version 08.0.95sT213 Compiled on Apr 24 2025 at 03:17:49 labeled as SPR08095s',
              name: 'AT-SAD-H07.2-250',
              protocols: ['lldp'],
            },
            observedAt: '2026-11-12T23:00:04Z',
            raw: {},
            source: 'lldp',
            warnings: [],
          },
        ],
        ports: [],
      },
      {
        interfaces: [],
        ipAddresses: ['192.0.2.25'],
        macAddress: unknownMAC,
        macAddresses: [unknownMAC],
        observations: [
          {
            fields: { description: 'Plain device description' },
            observedAt: '2026-11-12T23:00:05Z',
            raw: {},
            source: 'lldp',
            warnings: [],
          },
        ],
        ports: [],
      },
    ]
    file.links = [
      {
        local: { macAddress: x208MAC },
        observedAt: '2026-11-12T23:01:57Z',
        raw: {
          remoteSystemDescription:
            'Siemens, SIMATIC NET, SCALANCE SC636-2C, 6GK5 636-2GS00-2AC2, HW: Version 1, FW: Version V03.01.01, SVPTD397464',
        },
        remote: { macAddress: sc636MAC },
        source: 'lldp',
      },
      {
        local: { macAddress: x208MAC },
        observedAt: '2026-11-12T23:01:57Z',
        raw: {
          remoteSystemDescription:
            'Siemens, SIMATIC S7, CPU 1513F-1 PN, 6ES7 513-1FM03-0AB0, HW: Version 5, FW: Version V4.1.2, S C-U4A06W022026',
        },
        remote: { macAddress: s7MAC },
        source: 'lldp',
      },
      {
        local: { macAddress: x208MAC },
        observedAt: '2026-11-12T23:01:57Z',
        raw: {
          remoteSystemDescription:
            'Siemens, SIMATIC HMI, TP1200 Comfort, 6AV2 124-0MC01-0AX0, HW: 0, SW: V 17 0 0',
        },
        remote: { macAddress: hmiMAC },
        source: 'lldp',
      },
    ]

    const assets = parseOTserverOtter(JSON.stringify(file)).assets
    expect(assets.find(({ macAddress }) => macAddress === x208MAC)).toMatchObject({
      firmwareVersion: 'V4.05',
      hardwareVersion: '6',
      model: 'SCALANCE X208',
      orderNumber: '6GK5 208-0BA10-2AA3',
      productFamily: 'SIMATIC NET',
      vendor: 'Siemens',
    })
    expect(assets.find(({ macAddress }) => macAddress === sc636MAC)).toMatchObject({
      firmwareVersion: 'V03.01.01',
      hardwareVersion: '1',
      model: 'SCALANCE SC636-2C',
      orderNumber: '6GK5 636-2GS00-2AC2',
      productFamily: 'SIMATIC NET',
      vendor: 'Siemens',
    })
    expect(assets.find(({ macAddress }) => macAddress === s7MAC)).toMatchObject({
      firmwareVersion: 'V4.1.2',
      hardwareVersion: '5',
      model: 'CPU 1513F-1 PN',
      orderNumber: '6ES7 513-1FM03-0AB0',
      productFamily: 'SIMATIC S7',
      vendor: 'Siemens',
    })
    expect(assets.find(({ macAddress }) => macAddress === hmiMAC)).toMatchObject({
      hardwareVersion: '0',
      model: 'TP1200 Comfort',
      orderNumber: '6AV2 124-0MC01-0AX0',
      productFamily: 'SIMATIC HMI',
      softwareVersion: 'V 17 0 0',
    })
    expect(assets.find(({ macAddress }) => macAddress === ruckusMAC)).toMatchObject({
      description:
        'Ruckus Wireless, Inc. ICX7150-24-POE, IronWare Version 08.0.95sT213 Compiled on Apr 24 2025 at 03:17:49 labeled as SPR08095s',
      firmwareVersion: '08.0.95sT213',
      model: 'ICX7150-24-POE',
      vendor: 'Ruckus Wireless, Inc.',
    })
    const unknown = assets.find(({ macAddress }) => macAddress === unknownMAC)
    expect(unknown).toMatchObject({ description: 'Plain device description' })
    expect(unknown?.firmwareVersion).toBeUndefined()
    expect(unknown?.model).toBeUndefined()
    expect(unknown?.vendor).toBeUndefined()
  })

  it('retains PNIO evidence without promoting component serials to device identity', () => {
    const localMAC = randomMAC()
    const file = mutableExport(localMAC, randomMAC())
    file.devices[0].observations = [
      {
        source: 'profinet-dcp',
        observedAt: '2026-10-01T16:11:25Z',
        ipAddress: '172.30.0.10',
        fields: {
          macAddress: localMAC,
          manufacturer: 'Chengdu Zongheng Intelligence Control Technology Co., Ltd.',
          protocols: ['profinet', 'profinet-pnio'],
          softwareRevision: 'V1.2.3',
          status: 'online',
        },
        raw: {
          pnioRecords: [
            {
              api: 0,
              index: '0xAFF0',
              slot: 0,
              subslot: 1,
              parsed: {
                blockType: 32,
                hardwareRevision: '3',
                manufacturerId: '1234',
                manufacturerName: 'Chengdu Zongheng Intelligence Control Technology Co., Ltd.',
                orderId: 'ORD-1',
                profileId: '0102',
                serialNumber: 'SERIAL',
                softwareRevision: 'V1.2.3',
              },
            },
            {
              api: 0,
              index: '0xAFF5',
              slot: 0,
              subslot: 1,
              parsed: {
                blockType: 37,
                im5Data: [
                  {
                    blockType: 52,
                    imHardwareRevision: '3',
                    imOrderId: 'BBBB',
                    imSerialNumber: 'CCCCCCCCCCCCCCCC',
                    imSoftwareRevision: 'V1.2.3',
                    vendorId: '1234',
                    vendorName: 'Chengdu Zongheng Intelligence Control Technology Co., Ltd.',
                  },
                ],
              },
            },
          ],
        },
        warnings: [],
      },
    ]

    const [asset] = parseOTserverOtter(JSON.stringify(file)).assets
    expect(asset).toMatchObject({
      firmwareVersion: 'V1.2.3',
      hardwareVersion: '3',
      orderNumber: 'ORD-1',
      vendor: 'Chengdu Zongheng Intelligence Control Technology Co., Ltd.',
    })
    expect(asset.identity).toBeUndefined()
    expect(asset.serialNumber).toBeUndefined()
    expect(asset.observations?.[0]).toMatchObject({
      fields: {
        manufacturer: 'Chengdu Zongheng Intelligence Control Technology Co., Ltd.',
        softwareRevision: 'V1.2.3',
      },
      mergeFields: {
        protocols: ['profinet', 'profinet-pnio'],
        firmwareVersion: 'V1.2.3',
        vendor: 'Chengdu Zongheng Intelligence Control Technology Co., Ltd.',
      },
      quality: 'high',
      raw: { pnioRecords: expect.any(Array) },
      source: 'profinet-dcp',
    })
    const moduleOnly = mutableExport(randomMAC(), randomMAC())
    moduleOnly.devices[0].observations = [
      {
        source: 'profinet-dcp',
        observedAt: '2026-10-01T16:11:25Z',
        fields: { manufacturer: 'Acme', serialNumber: 'MODULE-SERIAL' },
        raw: {
          pnioRecords: [
            {
              api: 7,
              index: '0xAFF0',
              slot: 3,
              subslot: 1,
              parsed: { manufacturerId: '1234', serialNumber: 'MODULE-SERIAL' },
            },
          ],
        },
        warnings: [],
      },
    ]
    const [moduleAsset] = parseOTserverOtter(JSON.stringify(moduleOnly)).assets
    expect(moduleAsset.identity).toBeUndefined()
    expect(moduleAsset.serialNumber).toBeUndefined()
    expect(moduleAsset.observations?.[0]?.raw).toMatchObject({
      pnioRecords: [{ api: 7, slot: 3, subslot: 1 }],
    })
  })

  it('keeps placeholder names as evidence without merging them into asset names', () => {
    const file = mutableExport(randomMAC(), randomMAC())
    file.devices[0].observations![2].fields!.protocols = ['profinet', 'profinet-pnio']
    file.devices[0].observations!.push({
      source: 'snmp',
      observedAt: '2026-08-10T10:00:28Z',
      fields: { name: 'sysName Not Set' },
      raw: {},
      warnings: [],
    })
    file.devices[1].observations = [
      {
        source: 'lldp',
        observedAt: '2026-08-10T10:00:29Z',
        fields: { name: 'sysName Not Set', protocols: ['lldp'] },
        raw: {},
        warnings: [],
      },
    ]

    const [named, unnamed] = parseOTserverOtter(JSON.stringify(file)).assets
    expect(named.name).toBe('LAB-ASSET-1')
    expect(named.observations?.at(-1)).toMatchObject({
      fields: { name: 'sysName Not Set' },
      mergeFields: { macAddress: named.macAddress },
    })
    expect(named.observations?.at(-1)?.mergeFields).not.toHaveProperty('name')
    expect(named.observations?.[2].mergeFields?.protocols).toEqual(['profinet', 'profinet-pnio'])
    expect(unnamed.name).toBe(file.devices[1].macAddress)
    expect(unnamed.observations?.[0].mergeFields?.protocols).toEqual(['lldp'])
  })

  it('validates identities, observations, links, and untrusted field types', () => {
    expect(() => parseOTserverOtter('{')).toThrow('not valid JSON')
    expect(() =>
      parseOTserverOtter(JSON.stringify({ format: 'otserver-scan', schemaVersion: 2 })),
    ).toThrow('metadata are required')

    const localMAC = randomMAC()
    const remoteMAC = randomMAC()
    const cleaned = mutableExport(localMAC, remoteMAC)
    cleaned.devices = [
      {
        interfaces: [],
        macAddresses: [localMAC],
        macAddress: localMAC.toLowerCase().replaceAll(':', '-'),
        ipAddresses: [],
        observations: [
          {
            fields: {
              gatewayAddress: 'invalid',
              ipAddress: '999.1.1.1',
              lastSeen: 'not-a-date',
              macAddress: remoteMAC,
              name: 42,
              networkMask: false,
              osAccuracy: 101,
              protocols: ['s7', 's7', 'invalid', 1],
              status: 'broken',
              unknown: 'preserved',
            },
            observedAt: '2026-08-10T10:00:00Z',
            raw: {},
            source: 'future-protocol',
            warnings: ['kept'],
          },
        ],
        ports: [],
      },
    ]
    cleaned.links = []
    cleaned.warnings = ['warning']
    cleaned.errors = ['error']
    const result = parseOTserverOtter(JSON.stringify(cleaned))
    expect(result.assets[0]).toMatchObject({
      macAddress: localMAC,
      name: localMAC,
      observations: [
        {
          fields: {
            gatewayAddress: 'invalid',
            ipAddress: '999.1.1.1',
            lastSeen: 'not-a-date',
            macAddress: remoteMAC,
            name: 42,
            networkMask: false,
            osAccuracy: 101,
            protocols: ['s7', 's7', 'invalid', 1],
            status: 'broken',
            unknown: 'preserved',
          },
          interfaces: [],
          mergeFields: { macAddress: localMAC, protocols: ['s7'] },
          ports: [],
          quality: 'low',
          source: 'unknown',
          warnings: ['kept'],
        },
      ],
    })
    expect(result.warnings).toEqual(['warning', 'error'])

    const duplicate = mutableExport(localMAC, remoteMAC)
    duplicate.devices[1].macAddress = localMAC
    expect(() => parseOTserverOtter(JSON.stringify(duplicate))).toThrow('Duplicate device MAC')

    const noObservations = mutableExport(localMAC, remoteMAC)
    noObservations.devices = [
      {
        macAddress: localMAC,
        macAddresses: [localMAC],
        ipAddresses: [],
        observations: [],
        interfaces: [],
        ports: [],
      },
    ]
    expect(() => parseOTserverOtter(JSON.stringify(noObservations))).toThrow('has no observations')

    const missingRequiredArray = mutableExport(localMAC, remoteMAC)
    delete missingRequiredArray.devices[0].interfaces
    expect(() => parseOTserverOtter(JSON.stringify(missingRequiredArray))).toThrow(
      'missing required arrays',
    )

    const badObservation = mutableExport(localMAC, remoteMAC)
    badObservation.devices[0].observations![0].observedAt = 'invalid'
    expect(() => parseOTserverOtter(JSON.stringify(badObservation))).toThrow(
      'observedAt is invalid',
    )

    const badLinkMAC = mutableExport(localMAC, remoteMAC)
    badLinkMAC.links[0].local.macAddress = 'invalid'
    expect(() => parseOTserverOtter(JSON.stringify(badLinkMAC))).toThrow('local.macAddress')

    const badLinkDate = mutableExport(localMAC, remoteMAC)
    badLinkDate.links[0].observedAt = 'invalid'
    expect(() => parseOTserverOtter(JSON.stringify(badLinkDate))).toThrow('links[0].observedAt')

    const unknownLinkSource = mutableExport(localMAC, remoteMAC)
    unknownLinkSource.links[0].source = 1
    expect(() => parseOTserverOtter(JSON.stringify(unknownLinkSource))).toThrow(
      'links[0] is invalid',
    )
  })

  it('imports every contract shape and supported asset field while merging by quality', async () => {
    const payload: Payload = await getPayload({ config })
    const localMAC = randomMAC()
    const remoteMAC = randomMAC()
    let siteID: string | undefined
    let userID: string | undefined
    let importID: string | undefined

    try {
      const adminRole = await ensureAdminRole(payload)
      const plcClass = await ensureAssetClass(payload, 'plc')
      const user = await payload.create({
        collection: 'users',
        data: {
          email: `scanner-${randomUUID()}@example.test`,
          name: 'Scanner test',
          password: randomUUID(),
          role: adminRole.id,
        },
      })
      userID = user.id
      const site = await payload.create({
        collection: 'sites',
        data: { name: `Scanner site ${randomUUID()}`, type: await siteTypeID(payload) },
        overrideAccess: false,
        user,
      })
      siteID = site.id
      const file = exportFile(localMAC, remoteMAC)
      file.devices[0].observations[2].fields.protocols = ['profinet', 'profinet-pnio']
      const mutable = file as unknown as MutableExport
      const melsecRaw = {
        acquisition: {
          mechanism: 'active-query',
          messageRole: 'response',
          transportPeer: '192.0.2.10',
        },
        command: '0101',
        endCode: '0000',
        family: 'MELSEC-Q',
        framing: 'slmp-3e-binary',
        listeners: [{ address: '192.0.2.10', port: 6000, route: [], transport: 'udp' }],
        modelCode: '0263',
        modelName: 'Q02UCPU',
        modelScope: 'destination-module',
        observationId: randomUUID(),
        protocol: 'melsec',
        routing: { moduleIo: 1023, multidropStation: 0, network: 0, station: 255 },
        subcommand: '0000',
        subject: { ipAddress: '192.0.2.10', kind: 'endpoint' },
        transport: 'udp',
        vendor: 'Mitsubishi Electric',
      }
      mutable.devices[0].observations!.push(
        {
          source: 'os-fingerprint',
          observedAt: '2026-08-10T10:00:27Z',
          fields: { protocols: ['smb'] },
          raw: { protocol: 'smb' },
          warnings: [],
        },
        {
          source: 'snmp',
          observedAt: '2026-08-10T10:00:27Z',
          fields: { name: 'sysName Not Set' },
          raw: {},
          warnings: [],
        },
        {
          source: 'melsec',
          observedAt: '2026-08-10T10:00:29Z',
          fields: {
            ipAddress: '192.0.2.10',
            protocols: ['melsec'],
          },
          raw: melsecRaw,
          warnings: [],
        },
      )
      mutable.devices[1].observations!.push({
        source: 'lldp',
        observedAt: '2026-08-10T10:00:30Z',
        fields: { protocols: ['lldp'] },
        raw: {},
        warnings: [],
      })
      const data = Buffer.from(JSON.stringify(file))
      const imported = await payload.create({
        collection: 'asset-imports',
        data: {
          site: siteID,
          source: 'otserver-otter',
          sourceVersion: 'unknown',
          status: 'pending',
        },
        file: { data, mimetype: 'text/plain', name: 'scan.json', size: data.length },
        overrideAccess: false,
        user,
      })
      importID = imported.id
      expect(imported).toMatchObject({
        createdAssets: 2,
        scanMetadata: { scan: file.scan, scanner: file.scanner, diagnosticCount: 2 },
        skippedAssets: 1,
        sourceVersion: '0.2.0',
        status: 'completed',
        unresolved: file.unresolved,
        warnings: 'Scan warning\nScan error\n1 observation(s) require identity reconciliation.',
      })

      const assets = await payload.find({
        collection: 'assets',
        depth: 0,
        pagination: false,
        where: { site: { equals: siteID } },
      })
      const localAsset = assets.docs.find(({ macAddress }) => macAddress === localMAC)
      expect(localAsset).toMatchObject({
        assetClass: plcClass.id,
        catalogNumber: '6ES7 515-2AM02-0AB0',
        description: 'Test Device',
        fieldProvenance: {
          assetClass: { quality: 'medium', source: 'asset-class-rule' },
          vendor: { quality: 'medium', source: 'arp' },
        },
        firmwareVersion: '2.1.0',
        gatewayAddress: '192.0.2.1',
        hardwareVersion: 'HW-2',
        ipAddress: '192.0.2.10',
        lastSeen: '2026-08-10T10:00:29.000Z',
        location: 'Plant1/Line3/Cell2',
        macAddress: localMAC,
        model: 'SIMATIC S7-1500 CPU',
        name: 'Main PLC',
        networkMask: '255.255.255.0',
        operatingSystem: 'Embedded Linux',
        osAccuracy: 60,
        protocols: [
          'other',
          'netbios',
          'profinet',
          'profinet-pnio',
          'niagara-fox',
          'opc-ua',
          'dnp3',
          'iec61850',
          'modbus-tcp',
          'smb',
          'melsec',
        ],
        serialNumber: 'OPCLAB0001',
        status: 'online',
        vendor: 'Siemens AG',
      })
      expect(assets.docs.find(({ macAddress }) => macAddress === remoteMAC)?.protocols).toEqual([
        's7',
        'ethernet-ip',
        'lldp',
      ])
      const endpoints = await payload.find({
        collection: 'network-endpoints',
        depth: 0,
        where: { asset: { equals: localAsset!.id } },
      })
      expect(endpoints.docs[0]).toMatchObject({
        addresses: [
          {
            address: '192.0.2.10',
            gatewayAddress: '192.0.2.1',
            networkMask: '255.255.255.0',
          },
        ],
        interfaceKey: 'ifIndex:1',
        macAddress: localMAC,
        name: 'eth0',
        source: 'snmp',
      })
      const services = await payload.find({
        collection: 'service-bindings',
        depth: 0,
        where: { asset: { equals: localAsset!.id } },
      })
      expect(services.docs.find(({ protocol }) => protocol === 'netbios')).toMatchObject({
        address: '192.0.2.10',
        port: 137,
        protocol: 'netbios',
        source: 'netbios',
        transport: 'udp',
      })
      expect(services.docs.find(({ protocol }) => protocol === 'opc-ua')).toMatchObject({
        address: '192.0.2.10',
        port: 4840,
        protocol: 'opc-ua',
        route: '["backplane","slot=1"]',
        source: 'opc-ua',
        transport: 'tcp',
      })
      expect(services.docs.find(({ protocol }) => protocol === 'melsec')).toMatchObject({
        address: '192.0.2.10',
        port: 6000,
        transport: 'udp',
      })
      const observations = await payload.find({
        collection: 'asset-observations',
        depth: 0,
        pagination: false,
        where: { import: { equals: importID } },
      })
      expect(observations.docs).toHaveLength(13)
      expect(observations.docs.find(({ source }) => source === 'melsec')).toMatchObject({
        fields: {
          destinationModule: {
            model: 'Q02UCPU',
            modelCode: '0263',
            productFamily: 'MELSEC-Q',
            vendor: 'Mitsubishi Electric',
          },
          ipAddress: '192.0.2.10',
          protocols: ['melsec'],
        },
        quality: 'high',
      })
      expect(observations.docs.find(({ source }) => source === 'melsec')?.raw).toEqual(melsecRaw)
      expect(observations.docs.find(({ source }) => source === 'snmp')?.fields).toMatchObject({
        name: 'sysName Not Set',
      })
      expect(observations.docs.find(({ source }) => source === 'arp')).toMatchObject({
        fields: {
          description: 'ARP description',
          firmwareVersion: 'ARP-FW',
          gatewayAddress: '192.0.2.1',
          hardwareVersion: 'ARP-HW',
          ipAddress: '192.0.2.10',
          lastSeen: '2026-08-10T10:00:05Z',
          location: 'ARP location',
          macAddress: localMAC,
          model: 'ARP model',
          name: 'ARP name',
          networkMask: '255.255.255.0',
          operatingSystem: 'ARP OS',
          osAccuracy: 60,
          protocols: ['other'],
          serialNumber: 'ARP-SERIAL',
          status: 'online',
          vendor: 'Siemens AG',
        },
        interfaces: file.devices[0].interfaces,
        ports: file.devices[0].ports,
        quality: 'medium',
        raw: { ouiVendor: 'Siemens AG' },
        warnings: ['ARP warning'],
      })
      expect(observations.docs.find(({ source }) => source === 'netbios')).toMatchObject({
        fields: { name: 'MAIN-PLC', protocols: ['netbios'] },
        ports: [{ key: 'udp:137', source: 'netbios' }],
        quality: 'medium',
        raw: { unitId: '00:00:00:00:00:00', workgroup: 'OTLAB' },
      })
      expect(observations.docs.find(({ source }) => source === 'opc-ua')?.fields).toMatchObject({
        catalogNumber: '6ES7 515-2AM02-0AB0',
        protocolMetadata: { profile: 'DI' },
      })
      expect(observations.docs.map(({ quality }) => quality)).toEqual(
        expect.arrayContaining(['high', 'medium']),
      )
      const links = await payload.find({
        collection: 'topology-links',
        depth: 0,
        where: { import: { equals: importID } },
      })
      expect(links.docs[0]).toMatchObject({
        local: file.links[0].local,
        localAsset: expect.any(String),
        observedAt: '2026-08-10T10:00:30.000Z',
        raw: file.links[0].raw,
        remote: file.links[0].remote,
        remoteAsset: expect.any(String),
        source: 'lldp',
      })
    } finally {
      if (importID) {
        await payload.delete({
          collection: 'asset-observations',
          overrideAccess: true,
          where: { import: { equals: importID } },
        })
        await payload.delete({
          collection: 'topology-links',
          overrideAccess: true,
          where: { import: { equals: importID } },
        })
        await payload.delete({ collection: 'asset-imports', id: importID })
      }
      if (siteID) {
        const assets = await payload.find({
          collection: 'assets',
          depth: 0,
          pagination: false,
          where: { site: { equals: siteID } },
        })
        for (const asset of assets.docs)
          await payload.delete({ collection: 'assets', id: asset.id })
        await payload.delete({ collection: 'sites', id: siteID })
      }
      if (userID) await payload.delete({ collection: 'users', id: userID })
    }
  })

  it('imports the shared non-empty contract through identity, topology, and audit persistence', async () => {
    const payload: Payload = await getPayload({ config })
    const firstMAC = randomMAC()
    const secondMAC = randomMAC()
    let siteID: string | undefined
    let userID: string | undefined
    let importID: string | undefined

    try {
      const adminRole = await ensureAdminRole(payload)
      const user = await payload.create({
        collection: 'users',
        data: {
          email: `contract-${randomUUID()}@example.test`,
          name: 'Contract fixture operator',
          password: randomUUID(),
          role: adminRole.id,
        },
      })
      userID = user.id
      const site = await payload.create({
        collection: 'sites',
        data: { name: `Contract site ${randomUUID()}`, type: await siteTypeID(payload) },
        overrideAccess: false,
        user,
      })
      siteID = site.id

      let contents = await readFile(
        new URL('../../otserver-otter/contracts/otserver-scan-v2-valid.json', import.meta.url),
        'utf8',
      )
      for (const [original, replacement] of [
        ['02:10:00:00:00:01', firstMAC],
        ['02:10:00:00:00:02', secondMAC],
      ])
        contents = contents.replaceAll(original, replacement)
      const file = Buffer.from(contents)
      const imported = await payload.create({
        collection: 'asset-imports',
        data: { site: site.id, source: 'otserver-otter', sourceVersion: '0.4.0' } as never,
        file: {
          data: file,
          mimetype: 'application/json',
          name: 'shared-contract.json',
          size: file.length,
        },
        overrideAccess: false,
        user,
      })
      importID = imported.id
      expect(imported).toMatchObject({ createdAssets: 3, status: 'completed', skippedAssets: 1 })

      const assets = await payload.find({
        collection: 'assets',
        depth: 0,
        pagination: false,
        where: { site: { equals: site.id } },
      })
      const chassis = assets.docs.find(({ serialNumber }) => serialNumber === 'SNMP-ROOT')
      const physicalModule = assets.docs.find(({ serialNumber }) => serialNumber === 'SNMP-MODULE')
      expect(chassis).toMatchObject({
        macAddress: firstMAC,
        physicalKind: 'chassis',
        fieldProvenance: { vendor: { quality: 'high', source: 'snmp' } },
      })
      expect(physicalModule).toMatchObject({ physicalKind: 'module' })
      expect(assets.docs.find(({ macAddress }) => macAddress === secondMAC)).toMatchObject({
        name: 'Remote I/O',
        fieldProvenance: { name: { quality: 'medium', source: 'arp' } },
      })
      const identities = await payload.find({
        collection: 'asset-identifiers',
        depth: 0,
        pagination: false,
        where: { site: { equals: site.id } },
      })
      expect(identities.docs).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            asset: chassis!.id,
            authority: 'entity-mib',
            scope: 'chassis',
            serial: 'SNMP-ROOT',
            source: 'qualified-otter-v2',
          }),
          expect.objectContaining({
            asset: physicalModule!.id,
            authority: 'entity-mib',
            scope: 'module',
            serial: 'SNMP-MODULE',
            source: 'qualified-otter-v2',
          }),
        ]),
      )
      expect(chassis?.serialNumber).not.toBe('PNIO-SUBMODULE')

      const endpoints = await payload.find({
        collection: 'network-endpoints',
        depth: 0,
        pagination: false,
        where: { site: { equals: site.id } },
      })
      expect(endpoints.docs).toHaveLength(2)
      const installations = await payload.find({
        collection: 'asset-installations',
        depth: 0,
        pagination: false,
        where: { site: { equals: site.id } },
      })
      expect(installations.docs).toHaveLength(1)
      expect(installations.docs[0]).toMatchObject({
        parent: chassis!.id,
        module: physicalModule!.id,
      })
      const links = await payload.find({
        collection: 'topology-links',
        depth: 0,
        where: { import: { equals: imported.id } },
      })
      expect(links.docs).toHaveLength(2)
      const observations = await payload.find({
        collection: 'asset-observations',
        depth: 0,
        pagination: false,
        where: { import: { equals: imported.id } },
      })
      const fixture = JSON.parse(contents) as {
        devices: {
          macAddress: string
          observations: { source: string; raw: unknown }[]
        }[]
      }
      const expectedObservations = fixture.devices.flatMap((device) =>
        device.observations.map(({ source, raw }) => ({
          asset: assets.docs.find(({ macAddress }) => macAddress === device.macAddress)!.id,
          source,
          raw,
        })),
      )
      expectedObservations.push({
        asset: physicalModule!.id,
        source: 'snmp',
        raw: fixture.devices[0].observations.find(({ source }) => source === 'snmp')!.raw,
      })
      expect(observations.docs.map(({ asset, source, raw }) => ({ asset, source, raw }))).toEqual(
        expect.arrayContaining(expectedObservations),
      )
      expect(observations.docs).toHaveLength(expectedObservations.length)
      expect(
        observations.docs.find(
          ({ source, asset }) => source === 'profinet-dcp' && asset === chassis!.id,
        )?.raw,
      ).toMatchObject({
        pnioRecords: [{ api: 7, slot: 3, subslot: 1 }],
      })
      const audit = await payload.find({
        collection: 'audit-logs',
        depth: 0,
        pagination: false,
        where: {
          and: [
            { site: { equals: site.id } },
            { targetCollection: { equals: 'asset-observations' } },
          ],
        },
      })
      expect(audit.docs).toHaveLength(observations.docs.length)
      expect(audit.docs).toEqual(
        expect.arrayContaining(
          observations.docs.map(({ id, asset }) =>
            expect.objectContaining({ action: 'create', documentID: id, assetID: asset }),
          ),
        ),
      )
    } finally {
      if (importID) {
        await payload.delete({
          collection: 'asset-observations',
          overrideAccess: true,
          where: { import: { equals: importID } },
        })
        await payload.delete({
          collection: 'topology-links',
          overrideAccess: true,
          where: { import: { equals: importID } },
        })
        await payload.delete({ collection: 'asset-imports', id: importID })
      }
      if (siteID) {
        await payload.delete({
          collection: 'asset-installations',
          overrideAccess: true,
          where: { site: { equals: siteID } },
        })
        const assets = await payload.find({
          collection: 'assets',
          depth: 0,
          pagination: false,
          where: { site: { equals: siteID } },
        })
        for (const asset of assets.docs)
          await payload.delete({ collection: 'assets', id: asset.id })
        await payload.delete({
          collection: 'audit-logs',
          where: { site: { equals: siteID } },
        })
        await payload.delete({ collection: 'sites', id: siteID })
      }
      if (userID) await payload.delete({ collection: 'users', id: userID })
    }
  })

  it('normalizes legacy REST uploads while preserving permissions and audit identity', async () => {
    const payload: Payload = await getPayload({ config })
    const apiKey = randomUUID()
    const localMAC = randomMAC()
    const remoteMAC = randomMAC()
    let importID: string | undefined
    let roleID: string | undefined
    let userID: string | undefined
    const siteIDs: string[] = []

    const upload = async (site: string) => {
      const form = new FormData()
      form.append(
        '_payload',
        JSON.stringify({
          site,
          source: 'otserver-scanner',
          sourceVersion: '0.2.0',
          status: 'pending',
        }),
      )
      form.append(
        'file',
        new Blob([JSON.stringify(exportFile(localMAC, remoteMAC))], { type: 'application/json' }),
        'scan.json',
      )
      return handleEndpoints({
        config,
        path: '/api/asset-imports',
        request: new Request('http://localhost/api/asset-imports', {
          body: form,
          headers: { Authorization: `users API-Key ${apiKey}` },
          method: 'POST',
        }),
      })
    }

    try {
      const writableSite = await payload.create({
        collection: 'sites',
        data: { name: `API key site ${randomUUID()}`, type: await siteTypeID(payload) },
      })
      siteIDs.push(writableSite.id)
      const blockedSite = await payload.create({
        collection: 'sites',
        data: { name: `Blocked API key site ${randomUUID()}`, type: await siteTypeID(payload) },
      })
      siteIDs.push(blockedSite.id)
      const role = await payload.create({
        collection: 'user-roles',
        data: {
          name: `API key writer ${randomUUID()}`,
          permissions: [{ access: 'read-write', site: writableSite.id }],
        },
      })
      roleID = role.id
      const user = await payload.create({
        collection: 'users',
        data: {
          apiKey,
          email: `api-key-${randomUUID()}@example.test`,
          enableAPIKey: true,
          name: 'API key scanner user',
          password: randomUUID(),
          role: role.id,
        },
      })
      userID = user.id

      const visibleUser = await handleEndpoints({
        config,
        path: `/api/users/${user.id}`,
        request: new Request(`http://localhost/api/users/${user.id}`, {
          headers: { Authorization: `users API-Key ${apiKey}` },
        }),
      })
      expect(visibleUser.status).toBe(200)
      expect(JSON.stringify(await visibleUser.json())).not.toContain(apiKey)

      const response = await upload(writableSite.id)
      expect(response.status).toBe(201)
      const result = (await response.json()) as {
        doc: {
          createdAssets: number
          id: string
          source: string
          status: string
          updatedAssets: number
        }
      }
      importID = result.doc.id
      expect(result.doc).toMatchObject({
        createdAssets: 2,
        source: 'otserver-otter',
        status: 'completed',
        updatedAssets: 0,
      })

      const audit = await payload.find({
        collection: 'audit-logs',
        limit: 1,
        where: {
          and: [
            { targetCollection: { equals: 'asset-imports' } },
            { documentID: { equals: importID } },
            { actorID: { equals: user.id } },
          ],
        },
      })
      expect(audit.docs[0]?.actorEmail).toBe(user.email)
      expect((await upload(blockedSite.id)).status).toBe(403)

      await payload.update({
        collection: 'user-roles',
        data: { permissions: [{ access: 'read', site: writableSite.id }] },
        id: role.id,
      })
      expect((await upload(writableSite.id)).status).toBe(403)

      await payload.update({
        collection: 'users',
        data: { enableAPIKey: false },
        id: user.id,
      })
      expect((await upload(writableSite.id)).status).toBe(403)
    } finally {
      if (importID) {
        await payload.delete({
          collection: 'asset-observations',
          overrideAccess: true,
          where: { import: { equals: importID } },
        })
        await payload.delete({
          collection: 'topology-links',
          overrideAccess: true,
          where: { import: { equals: importID } },
        })
        await payload.delete({ collection: 'asset-imports', id: importID })
      }
      for (const site of siteIDs) {
        const assets = await payload.find({
          collection: 'assets',
          depth: 0,
          pagination: false,
          where: { site: { equals: site } },
        })
        for (const asset of assets.docs)
          await payload.delete({ collection: 'assets', id: asset.id })
      }
      if (userID) await payload.delete({ collection: 'users', id: userID })
      if (roleID) await payload.delete({ collection: 'user-roles', id: roleID })
      for (const site of siteIDs) await payload.delete({ collection: 'sites', id: site })
    }
  })

  it('imports self-report host observations with high quality, CISA fields, multi-adapter endpoints, and human precedence', async () => {
    const payload = await getPayload({ config })
    const admin = await payload.create({
      collection: 'users',
      data: {
        email: `self-report-import-${randomUUID()}@example.test`,
        name: 'Self-report import admin',
        password: randomUUID(),
        role: (await ensureAdminRole(payload)).id,
      },
    })
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Self-report site ${randomUUID()}`, type: await siteTypeID(payload) },
      overrideAccess: false,
      user: admin,
    })
    const primaryMAC = randomMAC()
    const secondaryMAC = randomMAC()
    const observedAt = '2026-12-11T12:00:00Z'
    const selfReportExport = {
      format: 'otserver-scan',
      schemaVersion: 2,
      scanner: { name: 'OTserver Otter', version: '0.20.0' },
      scan: {
        id: randomUUID(),
        startedAt: observedAt,
        finishedAt: '2026-12-11T12:00:05Z',
        targets: ['192.0.2.0/24'],
        interface: {
          id: 'eth0',
          name: 'eth0',
          macAddress: primaryMAC,
          addresses: ['192.0.2.50/24'],
        },
      },
      devices: [
        {
          macAddress: primaryMAC,
          macAddresses: [primaryMAC, secondaryMAC],
          ipAddresses: ['192.0.2.50', '198.51.100.10'],
          interfaces: [
            {
              key: 'self:eth0',
              source: 'self-report',
              name: 'eth0',
              description: 'Primary control adapter',
              macAddress: primaryMAC,
              ipAddresses: ['192.0.2.50'],
              operStatus: 'up',
              mtu: 1500,
            },
            {
              key: 'self:eth1',
              source: 'self-report',
              name: 'eth1',
              description: 'Secondary telemetry adapter',
              macAddress: secondaryMAC,
              ipAddresses: ['198.51.100.10'],
              operStatus: 'up',
              mtu: 1500,
            },
          ],
          ports: [],
          observations: [
            {
              source: 'arp',
              observedAt: '2026-12-11T11:59:59Z',
              ipAddress: '192.0.2.50',
              macAddress: primaryMAC,
              fields: {
                macAddress: primaryMAC,
                operatingSystem: 'Guessed Linux',
                osAccuracy: 60,
                protocols: ['other'],
                vendor: 'ARP OUI Vendor',
              },
              raw: { ouiVendor: 'ARP OUI Vendor' },
              warnings: [],
            },
            {
              source: 'self-report',
              observedAt,
              ipAddress: '192.0.2.50',
              macAddress: primaryMAC,
              fields: {
                description: 'Linux x86_64 host',
                firmwareVersion: '1.14.2',
                gatewayAddress: '192.0.2.1',
                hardwareVersion: 'Rev B',
                hostname: 'ot-scanner-01.plant.local',
                hypervisor: 'KVM',
                ipAddress: '192.0.2.50',
                lastSeen: observedAt,
                localTimeZone: 'Europe/Berlin',
                macAddress: primaryMAC,
                model: 'IPC427E',
                name: 'ot-scanner-01',
                networkAdapterVendor: 'Intel Corporation',
                networkMask: '255.255.255.0',
                operatingSystem: 'Ubuntu 24.04.1 LTS',
                operatingSystemVendor: 'Canonical',
                operatingSystemVersion: '24.04.1 (Linux 6.8.0)',
                osAccuracy: 100,
                partNumber: '6AG4141-5BC30-0FA0',
                productFamily: 'SIMATIC IPC',
                protocols: ['self-report'],
                serialNumber: 'SN-HOST-0001',
                status: 'online',
                vendor: 'Siemens AG',
              },
              raw: {
                architecture: 'x86_64',
                biosVendor: 'Siemens',
                kernelVersion: '6.8.0',
              },
              warnings: [],
            },
          ],
        },
      ],
      links: [],
      unresolved: [],
      warnings: [],
      errors: [],
    }
    const ajv = new Ajv2020({
      allErrors: true,
      allowUnionTypes: true,
      strict: true,
      strictRequired: false,
    })
    addFormats(ajv)
    const validate = ajv.compile(
      JSON.parse(await readFile('otserver-otter/contracts/otserver-scan-v2.schema.json', 'utf8')),
    )
    expect(validate(selfReportExport)).toBe(true)

    const parsed = parseOTserverOtter(JSON.stringify(selfReportExport))
    expect(parsed.assets).toHaveLength(1)
    expect(parsed.assets[0].identity).toBeUndefined()
    expect(parsed.assets[0].observations?.map(({ quality, source }) => [source, quality])).toEqual([
      ['arp', 'medium'],
      ['self-report', 'high'],
    ])

    let importID: string | undefined
    let secondImportID: string | undefined
    try {
      const payloadData = Buffer.from(JSON.stringify(selfReportExport))
      const imported = await payload.create({
        collection: 'asset-imports',
        data: {
          assetOverrides: { assetOwner: 'OT Operations' },
          site: site.id,
          source: 'otserver-otter',
          sourceVersion: '0.20.0',
          status: 'pending',
        },
        file: {
          data: payloadData,
          mimetype: 'application/json',
          name: 'self-report.json',
          size: payloadData.length,
        },
        overrideAccess: false,
        user: admin,
      })
      importID = imported.id
      expect(imported).toMatchObject({ status: 'completed', createdAssets: 1, updatedAssets: 0 })

      const assets = await payload.find({
        collection: 'assets',
        depth: 0,
        pagination: false,
        where: { site: { equals: site.id } },
      })
      expect(assets.docs).toHaveLength(1)
      const host = assets.docs[0]
      expect(host).toMatchObject({
        assetOwner: 'OT Operations',
        description: 'Linux x86_64 host',
        firmwareVersion: '1.14.2',
        gatewayAddress: '192.0.2.1',
        hardwareVersion: 'Rev B',
        hostname: 'ot-scanner-01.plant.local',
        hypervisor: 'KVM',
        ipAddress: '192.0.2.50',
        localTimeZone: 'Europe/Berlin',
        macAddress: primaryMAC,
        model: 'IPC427E',
        name: 'ot-scanner-01',
        networkAdapterVendor: 'Intel Corporation',
        networkMask: '255.255.255.0',
        operatingSystem: 'Ubuntu 24.04.1 LTS',
        operatingSystemVendor: 'Canonical',
        operatingSystemVersion: '24.04.1 (Linux 6.8.0)',
        osAccuracy: 100,
        partNumber: '6AG4141-5BC30-0FA0',
        productFamily: 'SIMATIC IPC',
        protocols: ['other', 'self-report'],
        serialNumber: 'SN-HOST-0001',
        status: 'online',
        vendor: 'Siemens AG',
      })
      expect(host.networkMACs?.map(({ address }) => address).sort()).toEqual(
        [primaryMAC, secondaryMAC].sort(),
      )
      expect(host.networkAddresses?.map(({ address }) => address).sort()).toEqual([
        '192.0.2.50',
        '198.51.100.10',
      ])
      expect(host.fieldProvenance).toMatchObject({
        assetOwner: { quality: 'human', source: 'human' },
        hostname: { quality: 'high', source: 'self-report' },
        operatingSystem: { quality: 'high', source: 'self-report' },
        vendor: { quality: 'high', source: 'self-report' },
      })

      // SMBIOS serial must remain descriptive and never auto-mint an asset-identifier key.
      const identifiers = await payload.find({
        collection: 'asset-identifiers',
        depth: 0,
        where: { asset: { equals: host.id } },
      })
      expect(identifiers.totalDocs).toBe(0)

      // Human edits must outrank subsequent high-quality self-report imports.
      await payload.update({
        collection: 'assets',
        id: host.id,
        data: { hostname: 'human-pinned-host.plant.local' },
        overrideAccess: false,
        user: admin,
      })
      const updatedExport = structuredClone(selfReportExport)
      updatedExport.scan.id = randomUUID()
      updatedExport.devices[0].observations[1].observedAt = '2026-12-11T12:05:00Z'
      updatedExport.devices[0].observations[1].fields.lastSeen = '2026-12-11T12:05:00Z'
      updatedExport.devices[0].observations[1].fields.hostname = 'overwritten-host.plant.local'
      updatedExport.devices[0].observations[1].fields.operatingSystemVersion =
        '24.04.2 (Linux 6.8.1)'
      const secondData = Buffer.from(JSON.stringify(updatedExport))
      const secondImport = await payload.create({
        collection: 'asset-imports',
        data: {
          site: site.id,
          source: 'otserver-otter',
          sourceVersion: '0.20.0',
          status: 'pending',
        },
        file: {
          data: secondData,
          mimetype: 'application/json',
          name: 'self-report-2.json',
          size: secondData.length,
        },
        overrideAccess: false,
        user: admin,
      })
      secondImportID = secondImport.id
      const refreshed = await payload.findByID({ collection: 'assets', id: host.id, depth: 0 })
      expect(refreshed.hostname).toBe('human-pinned-host.plant.local')
      expect(refreshed.operatingSystemVersion).toBe('24.04.2 (Linux 6.8.1)')
    } finally {
      for (const id of [secondImportID, importID]) {
        if (!id) continue
        await payload.delete({
          collection: 'asset-observations',
          overrideAccess: true,
          where: { import: { equals: id } },
        })
        await payload.delete({ collection: 'asset-imports', id })
      }
      const assets = await payload.find({
        collection: 'assets',
        depth: 0,
        pagination: false,
        where: { site: { equals: site.id } },
      })
      for (const asset of assets.docs) await payload.delete({ collection: 'assets', id: asset.id })
      await payload.delete({ collection: 'sites', id: site.id })
      await payload.delete({ collection: 'users', id: admin.id })
    }
  })

  it('validates and imports Micro-Otter inventory-v1 observations and self-report-v2 against the canonical schema', async () => {
    const payload = await getPayload({ config })
    const admin = await payload.create({
      collection: 'users',
      data: {
        email: `micro-otter-import-${randomUUID()}@example.test`,
        name: 'Micro-Otter import admin',
        password: randomUUID(),
        role: (await ensureAdminRole(payload)).id,
      },
    })
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Micro-Otter site ${randomUUID()}`, type: await siteTypeID(payload) },
      overrideAccess: false,
      user: admin,
    })
    const primaryMAC = randomMAC()
    const secondaryMAC = randomMAC()
    const selfMAC = randomMAC()
    const observedAt = '2026-12-12T10:00:00Z'
    const agentID = randomUUID()
    const smbiosUUID = randomUUID()

    const microOtterDoc = {
      schema: 'micro-otter.inventory' as const,
      schema_version: 1 as const,
      agent: { version: '0.2.0', id: agentID },
      identity: {
        hostname: 'hmi-station-01',
        fqdn: 'hmi-station-01.plant.local',
        manufacturer: 'Siemens AG',
        model: 'SIMATIC IPC647E',
        serial_number: 'SMBIOS-HMI-9001',
        smbios_uuid: smbiosUUID,
        sku: '6AG4112-3GM10-0XX0',
        asset_tag: 'PLANT-HMI-01',
        asset_type: 'workstation',
        virtualized: false,
      },
      hardware: {
        cpu: {
          manufacturer: 'Intel',
          model: 'Xeon W-1270E',
          architecture: 'x86_64',
          cores: 8,
          threads: 16,
        },
        memory_bytes: 34_359_738_368,
        memory_modules: [
          {
            capacity_bytes: 17_179_869_184,
            manufacturer: 'Samsung',
            part_number: 'M378A2K43DB1',
            speed_mhz: 3200,
            type: 'DDR4',
          },
        ],
        motherboard: { manufacturer: 'Siemens AG', model: 'IPC647E-MB' },
        bios: {
          manufacturer: 'American Megatrends',
          version: 'V27.01.05',
          release_date: '2025-09-01',
        },
        storage: [
          {
            device: '/dev/nvme0n1',
            manufacturer: 'Samsung',
            model: 'PM9A3',
            type: 'nvme',
            capacity_bytes: 512_110_190_592,
          },
        ],
        graphics: [{ manufacturer: 'Intel', model: 'UHD Graphics P630' }],
        tpm: { present: true, enabled: true, version: '2.0', manufacturer: 'Infineon' },
      },
      os: {
        family: 'linux' as const,
        name: 'Ubuntu 24.04.1 LTS',
        distribution: 'ubuntu',
        edition: 'Server',
        version: '24.04.1',
        kernel_version: '6.8.0-49-generic',
        architecture: 'x86_64',
        install_date: '2025-01-15T08:00:00Z',
        last_boot_time: '2026-12-01T06:30:00Z',
      },
      network: {
        interfaces: [
          {
            name: 'eno1',
            description: 'Control LAN',
            type: 'ethernet',
            mac: primaryMAC.toLowerCase(),
            addresses: [{ ip: '192.0.2.80', prefix: 24 }],
            status: 'up',
            virtual: false,
            speed_mbps: 1000,
            vlan_id: 20,
          },
          {
            name: 'eno2',
            description: 'Backup LAN',
            type: 'ethernet',
            mac: secondaryMAC.toLowerCase(),
            addresses: [{ ip: '198.51.100.80', prefix: 24 }],
            status: 'up',
            virtual: false,
            speed_mbps: 1000,
          },
        ],
        default_gateways: ['192.0.2.1'],
        dns_servers: ['192.0.2.53'],
      },
      software: [
        {
          name: 'openssl',
          version: '3.0.13-0ubuntu3.4',
          vendor: 'Canonical',
          package_id: 'openssl',
          manager: 'dpkg',
          architecture: 'amd64',
          scope: 'system',
          purl: 'pkg:deb/ubuntu/openssl@3.0.13-0ubuntu3.4?arch=amd64',
        },
        {
          name: 'scada-hmi-runtime',
          version: '4.2.1',
          vendor: 'Plant Systems',
          manager: 'dpkg',
          architecture: 'amd64',
          scope: 'system',
        },
      ],
      security: {
        secure_boot: true,
        tpm: { present: true, enabled: true, version: '2.0', manufacturer: 'Infineon' },
        firewall: { enabled: true, status: 'active', profiles: ['default'] },
        disk_encryption: { enabled: true, status: 'luks2', volumes: ['/dev/nvme0n1p3'] },
        security_software: [
          {
            name: 'ClamAV',
            type: 'antivirus',
            vendor: 'Cisco',
            version: '1.0.7',
            enabled: true,
            up_to_date: true,
            status: 'active',
          },
        ],
        os_updates: {
          last_checked: '2026-12-12T06:00:00Z',
          pending_count: 2,
          installed_count: 412,
        },
      },
      custom: { line: 'Packaging-2', cell: 'Cell-B' },
      overrides: { 'identity.asset_tag': { source: 'static' as const } },
      status: {
        identity: 'ok' as const,
        hardware: 'ok' as const,
        os: 'ok' as const,
        network: 'ok' as const,
        software: 'ok' as const,
        security: 'ok' as const,
        custom: 'ok' as const,
      },
    }

    // Validate against the canonical Micro-Otter schema via nested submodule.
    const ajv = new Ajv2020({
      allErrors: true,
      allowUnionTypes: true,
      strict: true,
      strictRequired: false,
    })
    addFormats(ajv)
    const microOtterSchema = JSON.parse(
      await readFile('otserver-otter/micro-otter/contracts/inventory-v1.schema.json', 'utf8'),
    )
    const validateCanonicalMicroOtter = ajv.compile(microOtterSchema)
    expect(validateCanonicalMicroOtter(microOtterDoc)).toBe(true)
    expect(validateMicroOtterInventoryV1(microOtterDoc)).toMatchObject({ valid: true })

    // Runtime validator must reject schema-invalid documents identically.
    for (const invalidDoc of [
      { ...microOtterDoc, schema_version: 2 },
      { ...microOtterDoc, unexpected_field: true },
      { ...microOtterDoc, agent: { version: '0.2.0', id: 'not-a-uuid' } },
      { ...microOtterDoc, os: { ...microOtterDoc.os, family: 'macos' } },
      { ...microOtterDoc, software: [{ name: '' }] },
      {
        ...microOtterDoc,
        network: { interfaces: [{ name: 'eth0', vlan_id: 5000 }] },
      },
    ]) {
      expect(validateCanonicalMicroOtter(invalidDoc)).toBe(false)
      expect(validateMicroOtterInventoryV1(invalidDoc).valid).toBe(false)
    }

    const selfReportV2Doc = {
      schema: 'micro-otter.inventory' as const,
      schema_version: 1 as const,
      agent: { version: '0.21.0', id: randomUUID() },
      identity: {
        hostname: 'otter-scanner-v2',
        fqdn: 'otter-scanner-v2.plant.local',
        manufacturer: 'Dell Inc.',
        model: 'OptiPlex 7010',
        serial_number: 'SMBIOS-SCAN-02',
        hypervisor: 'KVM',
      },
      os: {
        family: 'linux' as const,
        name: 'Debian GNU/Linux 12 (bookworm)',
        distribution: 'debian',
        version: '12',
        kernel_version: '6.1.0',
        architecture: 'x86_64',
      },
      software: [{ name: 'otserver-otter', version: '0.21.0', manager: 'dpkg' }],
      network: {
        interfaces: [{ name: 'eth0', mac: selfMAC, addresses: [{ ip: '192.0.2.50', prefix: 24 }] }],
      },
    }
    expect(validateCanonicalMicroOtter(selfReportV2Doc)).toBe(true)

    const scanExport = {
      format: 'otserver-scan',
      schemaVersion: 2,
      scanner: { name: 'OTserver Otter', version: '0.21.0' },
      scan: {
        id: randomUUID(),
        startedAt: observedAt,
        finishedAt: '2026-12-12T10:00:10Z',
        targets: ['192.0.2.0/24'],
        interface: {
          id: 'eth0',
          name: 'eth0',
          macAddress: selfMAC,
          addresses: ['192.0.2.50/24'],
        },
      },
      devices: [
        {
          macAddress: primaryMAC,
          macAddresses: [primaryMAC, secondaryMAC],
          ipAddresses: ['192.0.2.80', '198.51.100.80'],
          interfaces: [
            {
              key: 'micro-otter:eno1',
              source: 'micro-otter',
              name: 'eno1',
              description: 'Control LAN',
              macAddress: primaryMAC,
              ipAddresses: ['192.0.2.80'],
              operStatus: 'up',
              speed: 1_000_000_000,
            },
          ],
          ports: [{ key: 'tcp:7984', source: 'micro-otter' }],
          observations: [
            {
              source: 'arp',
              observedAt: '2026-12-12T09:59:59Z',
              ipAddress: '192.0.2.80',
              macAddress: primaryMAC,
              fields: {
                macAddress: primaryMAC,
                operatingSystem: 'Low-confidence OS guess',
                osAccuracy: 40,
                protocols: ['other'],
                vendor: 'ARP OUI Vendor',
              },
              raw: { ouiVendor: 'ARP OUI Vendor' },
              warnings: [],
            },
            {
              source: 'micro-otter',
              observedAt,
              ipAddress: '192.0.2.80',
              macAddress: primaryMAC,
              fields: {
                ipAddress: '192.0.2.80',
                macAddress: primaryMAC,
                lastSeen: observedAt,
                protocols: ['micro-otter'],
              },
              raw: {
                observationId: randomUUID(),
                subject: { kind: 'device', macAddress: primaryMAC },
                endpoint: 'https://192.0.2.80:7984/api/v1/all',
                port: 7984,
                authMode: 'mtls_pq',
                trustMode: 'ca',
                listeners: [{ address: '192.0.2.80', transport: 'tcp', port: 7984 }],
                microOtterInventory: microOtterDoc,
              },
              warnings: [],
            },
            {
              source: 'self-report',
              observedAt,
              macAddress: primaryMAC,
              fields: {},
              raw: { microOtterInventory: selfReportV2Doc },
              warnings: [],
            },
          ],
        },
        {
          macAddress: selfMAC,
          macAddresses: [selfMAC],
          ipAddresses: ['192.0.2.50'],
          interfaces: [
            {
              key: 'self-report:eth0',
              source: 'self-report',
              name: 'eth0',
              macAddress: selfMAC,
              ipAddresses: ['192.0.2.50'],
              operStatus: 'up',
            },
          ],
          ports: [],
          observations: [
            {
              source: 'self-report',
              observedAt,
              ipAddress: '192.0.2.50',
              macAddress: selfMAC,
              fields: {
                ipAddress: '192.0.2.50',
                macAddress: selfMAC,
                localTimeZone: 'Europe/Berlin',
                lastSeen: observedAt,
                protocols: ['self-report'],
              },
              raw: {
                observationId: randomUUID(),
                subject: { kind: 'device', macAddress: selfMAC },
                architecture: 'x86_64',
                microOtterInventory: selfReportV2Doc,
              },
              warnings: [],
            },
          ],
        },
      ],
      links: [],
      unresolved: [],
      warnings: [],
      errors: [],
    }

    const validateScanSchema = ajv.compile(
      JSON.parse(await readFile('otserver-otter/contracts/otserver-scan-v2.schema.json', 'utf8')),
    )
    expect(validateScanSchema(scanExport)).toBe(true)

    // Discovery-only micro-otter observations (e.g. password authentication required) must not fail
    // the import and must emit a usable warning explaining why inventory was not collected.
    const passwordRequiredScan = structuredClone(scanExport)
    ;(passwordRequiredScan.devices[0].observations as Record<string, unknown>[])[1] = {
      source: 'micro-otter',
      observedAt,
      ipAddress: '192.0.2.80',
      macAddress: primaryMAC,
      fields: {
        ipAddress: '192.0.2.80',
        macAddress: primaryMAC,
        lastSeen: observedAt,
        networkAdapterVendor: 'Raspberry Pi Trading Ltd',
        protocols: ['micro-otter'],
        status: 'online',
        summary: 'Micro-Otter agent v0.2.4 (password authentication required)',
      },
      raw: {
        observationId: randomUUID(),
        subject: { kind: 'device', macAddress: primaryMAC },
        endpoint: 'https://192.0.2.80:7984/',
        port: 7984,
        authMode: 'password',
        authenticated: false,
        inventoryCollected: false,
        trustMode: 'unpinned',
        listeners: [{ address: '192.0.2.80', transport: 'tcp', port: 7984 }],
      },
      warnings: [],
    }
    const parsedPasswordRequired = parseOTserverOtter(JSON.stringify(passwordRequiredScan))
    expect(parsedPasswordRequired.assets).toHaveLength(2)
    expect(parsedPasswordRequired.warnings).toContain(
      `Micro-Otter inventory was not collected for 192.0.2.80 (${primaryMAC}): Micro-Otter agent v0.2.4 (password authentication required). Configure Micro-Otter password credentials for this scan and re-scan to collect host inventory.`,
    )
    expect(
      parsedPasswordRequired.assets
        .find((asset) => asset.macAddress === primaryMAC)
        ?.observations?.find((obs) => obs.source === 'micro-otter')?.warnings,
    ).toContain(
      `Micro-Otter inventory was not collected for 192.0.2.80 (${primaryMAC}): Micro-Otter agent v0.2.4 (password authentication required). Configure Micro-Otter password credentials for this scan and re-scan to collect host inventory.`,
    )

    // Missing or malformed microOtterInventory must fail closed.
    const missingInventory = structuredClone(scanExport)
    delete (missingInventory.devices[0].observations[1].raw as Record<string, unknown>)
      .microOtterInventory
    expect(() => parseOTserverOtter(JSON.stringify(missingInventory))).toThrow(
      /microOtterInventory is required/i,
    )

    const malformedInventory = structuredClone(scanExport)
    ;(
      malformedInventory.devices[0].observations[1].raw as Record<string, unknown>
    ).microOtterInventory = { schema: 'micro-otter.inventory', schema_version: 99 }
    expect(() => parseOTserverOtter(JSON.stringify(malformedInventory))).toThrow(
      /microOtterInventory is invalid/i,
    )

    const secretLeak = structuredClone(scanExport)
    ;(
      secretLeak.devices[0].observations[1].raw as {
        microOtterInventory: { custom: Record<string, unknown> }
      }
    ).microOtterInventory.custom.db_password = 'leaked'
    expect(() => parseOTserverOtter(JSON.stringify(secretLeak))).toThrow(/secret-like field/i)

    let importID: string | undefined
    try {
      const payloadData = Buffer.from(JSON.stringify(scanExport))
      const imported = await payload.create({
        collection: 'asset-imports',
        data: {
          site: site.id,
          source: 'otserver-otter',
          sourceVersion: '0.21.0',
          status: 'pending',
        },
        file: {
          data: payloadData,
          mimetype: 'application/json',
          name: 'micro-otter.json',
          size: payloadData.length,
        },
        overrideAccess: false,
        user: admin,
      })
      importID = imported.id
      expect(imported).toMatchObject({ status: 'completed', createdAssets: 2, updatedAssets: 0 })
      const { docs: selfReports } = await payload.find({
        collection: 'asset-observations',
        depth: 0,
        where: { import: { equals: imported.id }, source: { equals: 'self-report' } },
      })
      expect(selfReports).toHaveLength(2)
      const unresolvedReport = selfReports.find(({ asset }) => !asset)
      expect(unresolvedReport).toMatchObject({
        site: site.id,
        raw: { microOtterInventory: selfReportV2Doc },
      })
      expect(imported.unresolved).toEqual([
        expect.objectContaining({ source: 'self-report', observationID: unresolvedReport!.id }),
      ])

      const assets = await payload.find({
        collection: 'assets',
        depth: 0,
        pagination: false,
        where: { site: { equals: site.id } },
      })
      expect(assets.docs).toHaveLength(2)
      const hmi = assets.docs.find((asset) => asset.macAddress === primaryMAC)!
      expect(hmi).toMatchObject({
        endpointProtection: 'ClamAV (1.0.7, enabled, up to date, active)',
        firmwareVersion: 'V27.01.05',
        gatewayAddress: '192.0.2.1',
        hostname: 'hmi-station-01.plant.local',
        ipAddress: '192.0.2.80',
        model: 'SIMATIC IPC647E',
        name: 'hmi-station-01',
        networkMask: '255.255.255.0',
        operatingSystem: 'Ubuntu 24.04.1 LTS',
        operatingSystemVendor: 'Canonical',
        operatingSystemVersion: '24.04.1 (Linux 6.8.0-49-generic)',
        osAccuracy: 100,
        partNumber: '6AG4112-3GM10-0XX0',
        protocols: expect.arrayContaining(['other', 'micro-otter']),
        serialNumber: 'SMBIOS-HMI-9001',
        status: 'online',
        vendor: 'Siemens AG',
      })
      expect(hmi.networkMACs?.map(({ address }) => address).sort()).toEqual(
        [primaryMAC, secondaryMAC].sort(),
      )
      expect(hmi.fieldProvenance).toMatchObject({
        hostname: { quality: 'high', source: 'micro-otter' },
        operatingSystem: { quality: 'high', source: 'micro-otter' },
        vendor: { quality: 'high', source: 'micro-otter' },
      })

      // SMBIOS serial must remain descriptive and never auto-mint an asset-identifier key.
      const identifiers = await payload.find({
        collection: 'asset-identifiers',
        depth: 0,
        where: { asset: { equals: hmi.id } },
      })
      expect(identifiers.totalDocs).toBe(0)

      // Asset panel must surface the validated Micro-Otter host inventory snapshot.
      const hmiPanel = await loadAssetPanel({
        asset: hmi,
        payload,
        user: admin,
        historyPage: 1,
        discoveryPage: 1,
        topologyPage: 1,
        pageSize: 50,
      })
      expect(hmiPanel.hostInventory).toMatchObject({
        source: 'micro-otter',
        inventory: {
          schema: 'micro-otter.inventory',
          agent: { id: agentID, version: '0.2.0' },
          software: expect.arrayContaining([expect.objectContaining({ name: 'openssl' })]),
          security: expect.objectContaining({ secure_boot: true }),
        },
      })

      const scannerHost = assets.docs.find((asset) => asset.macAddress === selfMAC)!
      expect(scannerHost).toMatchObject({
        hostname: 'otter-scanner-v2.plant.local',
        hypervisor: 'KVM',
        localTimeZone: 'Europe/Berlin',
        model: 'OptiPlex 7010',
        name: 'otter-scanner-v2',
        operatingSystem: 'Debian GNU/Linux 12 (bookworm)',
        operatingSystemVendor: 'Debian',
        protocols: ['self-report'],
        serialNumber: 'SMBIOS-SCAN-02',
        vendor: 'Dell Inc.',
      })
      const scannerPanel = await loadAssetPanel({
        asset: scannerHost,
        payload,
        user: admin,
        historyPage: 1,
        discoveryPage: 1,
        topologyPage: 1,
        pageSize: 50,
      })
      expect(scannerPanel.hostInventory).toMatchObject({
        source: 'self-report',
        inventory: {
          software: [expect.objectContaining({ name: 'otserver-otter', version: '0.21.0' })],
        },
      })
    } finally {
      if (importID) {
        await payload.delete({
          collection: 'asset-observations',
          overrideAccess: true,
          where: { import: { equals: importID } },
        })
        await payload.delete({ collection: 'asset-imports', id: importID })
      }
      const assets = await payload.find({
        collection: 'assets',
        depth: 0,
        pagination: false,
        where: { site: { equals: site.id } },
      })
      for (const asset of assets.docs) await payload.delete({ collection: 'assets', id: asset.id })
      await payload.delete({ collection: 'sites', id: site.id })
      await payload.delete({ collection: 'users', id: admin.id })
    }
  })

  it('binds services to the owning interface when another interface shares the same MAC without the IP', async () => {
    const payload = await getPayload({ config })
    const suffix = randomUUID().slice(0, 8)
    const admin = await payload.create({
      collection: 'users',
      data: {
        email: `same-mac-${suffix}@otserver.test`,
        name: 'Same MAC test admin',
        password: randomUUID(),
        role: (await ensureAdminRole(payload)).id,
      },
    })
    const site = await payload.create({
      collection: 'sites',
      data: { name: `Same MAC Site ${suffix}`, type: await siteTypeID(payload) },
      overrideAccess: false,
      user: admin,
    })
    const mac = randomMAC()
    const targetIP = '10.1.0.141'
    const port = 34839
    const agentID = randomUUID()
    let importID: string | undefined

    try {
      const scan = {
        format: 'otserver-scan',
        schemaVersion: 2,
        scanner: { name: 'OTserver Otter', version: '0.21.0' },
        scan: {
          id: randomUUID(),
          startedAt: '2026-12-13T21:00:00Z',
          finishedAt: '2026-12-13T21:00:01Z',
          targets: [targetIP],
          interface: { id: 'eth0', name: 'eth0', macAddress: mac },
        },
        devices: [
          {
            macAddress: mac,
            macAddresses: [mac],
            ipAddresses: [targetIP],
            interfaces: [],
            ports: [{ key: `tcp:${port}`, source: 'micro-otter' }],
            observations: [
              {
                source: 'micro-otter',
                observedAt: '2026-12-13T21:00:01Z',
                ipAddress: targetIP,
                macAddress: mac,
                fields: { protocols: ['micro-otter'] },
                raw: {
                  listeners: [{ address: targetIP, transport: 'tcp', port, route: [] }],
                  microOtterInventory: {
                    schema: 'micro-otter.inventory',
                    schema_version: 1,
                    agent: { id: agentID, version: '0.2.0' },
                    identity: { hostname: `azure-runner-${suffix}` },
                    network: {
                      interfaces: [
                        {
                          name: 'eth0',
                          type: 'ethernet',
                          mac,
                          addresses: [{ ip: targetIP, prefix: 24 }],
                        },
                        {
                          name: 'enP12345s1',
                          type: 'ethernet',
                          mac,
                          addresses: [],
                        },
                      ],
                    },
                  },
                },
                warnings: [],
              },
            ],
          },
        ],
        links: [],
        unresolved: [],
        warnings: [],
        errors: [],
      }

      const payloadData = Buffer.from(JSON.stringify(scan))
      const imported = await payload.create({
        collection: 'asset-imports',
        data: {
          site: site.id,
          source: 'otserver-otter',
          sourceVersion: '0.21.0',
          status: 'pending',
        },
        file: {
          data: payloadData,
          mimetype: 'application/json',
          name: `same-mac-${suffix}.json`,
          size: payloadData.length,
        },
        overrideAccess: false,
        user: admin,
      })
      importID = imported.id
      expect(imported).toMatchObject({ status: 'completed', createdAssets: 1, updatedAssets: 0 })

      const assets = await payload.find({
        collection: 'assets',
        depth: 0,
        where: { site: { equals: site.id } },
      })
      expect(assets.docs).toHaveLength(1)
      const [asset] = assets.docs

      const endpoints = await payload.find({
        collection: 'network-endpoints',
        depth: 0,
        where: { asset: { equals: asset.id } },
      })
      expect(endpoints.docs).toHaveLength(1)
      expect(endpoints.docs[0]).toMatchObject({
        macAddress: mac,
        name: 'eth0',
        addresses: [expect.objectContaining({ address: targetIP })],
      })

      const bindings = await payload.find({
        collection: 'service-bindings',
        depth: 0,
        where: { asset: { equals: asset.id }, protocol: { equals: 'micro-otter' } },
      })
      expect(bindings.docs).toMatchObject([
        { site: site.id, address: targetIP, transport: 'tcp', port, source: 'micro-otter' },
      ])
    } finally {
      if (importID) {
        await payload.delete({
          collection: 'asset-observations',
          overrideAccess: true,
          where: { import: { equals: importID } },
        })
        await payload.delete({ collection: 'asset-imports', id: importID })
      }
      const assets = await payload.find({
        collection: 'assets',
        depth: 0,
        pagination: false,
        where: { site: { equals: site.id } },
      })
      for (const asset of assets.docs) await payload.delete({ collection: 'assets', id: asset.id })
      await payload.delete({ collection: 'sites', id: site.id })
      await payload.delete({ collection: 'users', id: admin.id })
    }
  })
})
