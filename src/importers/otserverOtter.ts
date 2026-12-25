import { isIP } from 'node:net'

import type { DataQuality } from './assetQuality'
import {
  importedProtocols,
  type ImportedAsset,
  type ImportedObservation,
  type ImportedTopologyLink,
  type ImportResult,
} from './types'
import { normalizeMAC } from '../domain/network'
import { isSecretField } from '../domain/secretFields'
import {
  dpwsEndpointReference,
  endpointEvidence,
  expandPhysicalEvidence,
  serviceEvidence,
  type EndpointEvidence,
} from '../identity/evidence'
import { text } from '../identity/keys'
import {
  findRawMicroOtterInventory,
  isCurrentMicroOtterSection,
  mapMicroOtterInventoryFields,
  matchesMicroOtterTarget,
  microOtterEndpointEvidence,
  validateMicroOtterInventoryV1,
} from './microOtter'
import {
  assertOtterObservationFits,
  inventorySizeBudget,
  MAX_OTTER_IMPORT_FILE_SIZE,
  unresolvedOtterObservation,
} from './otterScanSize'

export { MAX_OTTER_IMPORT_FILE_SIZE } from './otterScanSize'

const macPattern = /^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/
const uuidPattern = /^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i
const dateTimePattern =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/
const sources: Record<string, DataQuality> = {
  arp: 'medium',
  bacnet: 'medium',
  'beckhoff-ads': 'high',
  cdp: 'medium',
  dnp3: 'medium',
  dpws: 'high',
  'ethernet-ip': 'high',
  http: 'low',
  https: 'low',
  iec61850: 'medium',
  lldp: 'medium',
  mdns: 'low',
  melsec: 'high',
  'micro-otter': 'high',
  'modbus-tcp': 'medium',
  netbios: 'medium',
  'niagara-fox': 'medium',
  'omron-fins': 'medium',
  'opc-ua': 'medium',
  'os-fingerprint': 'medium',
  'profinet-dcp': 'high',
  s7: 'medium',
  'self-report': 'high',
  snmp: 'high',
  unknown: 'low',
}
const allowedFields = new Set([
  'partNumber',
  'orderNumber',
  'productFamily',
  'softwareVersion',
  'versionComponent',
  'catalogNumber',
  'description',
  'endpointProtection',
  'firmwareVersion',
  'gatewayAddress',
  'hardwareVersion',
  'hostname',
  'hypervisor',
  'ipAddress',
  'lastSeen',
  'localTimeZone',
  'location',
  'macAddress',
  'model',
  'name',
  'networkAdapterVendor',
  'networkMask',
  'operatingSystem',
  'operatingSystemVendor',
  'operatingSystemVersion',
  'osAccuracy',
  'protocols',
  'serialNumber',
  'status',
  'vendor',
])
const allowedProtocols = new Set<string>(importedProtocols)
const textFields = new Set(
  [...allowedFields].filter((field) => !['osAccuracy', 'protocols'].includes(field)),
)

const record = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

const array = (value: unknown): unknown[] => (Array.isArray(value) ? value : [])
const isRecord = (value: unknown): value is Record<string, unknown> =>
  Boolean(value && typeof value === 'object' && !Array.isArray(value))
const isDateTime = (value: unknown): value is string =>
  typeof value === 'string' && dateTimePattern.test(value) && !Number.isNaN(Date.parse(value))
const isStringList = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((item) => typeof item === 'string')

const rejectSecrets = (value: unknown, path = '$', depth = 0) => {
  if (!value || typeof value !== 'object') return
  if (depth > 90) throw new Error('Otter JSON exceeds the evidence storage nesting limit.')
  const entries = value as Record<string, unknown>
  for (const key in entries) {
    if (!Object.hasOwn(entries, key)) continue
    if (isSecretField(key))
      throw new Error(`Otter export contains a secret-like field at ${path}.${key}.`)
    rejectSecrets(entries[key], `${path}.${key}`, depth + 1)
  }
}

const mac = (value: unknown, label: string) => {
  if (typeof value !== 'string' || !macPattern.test(normalizeMAC(value))) {
    throw new Error(`${label} must contain a normalized MAC address.`)
  }
  return normalizeMAC(value)
}

const safeFields = (value: unknown, identity: string) => {
  const fields = Object.fromEntries(
    Object.entries(record(value)).filter(([key]) => allowedFields.has(key)),
  )
  if (identity) fields.macAddress = identity
  else delete fields.macAddress
  for (const field of textFields) {
    if (fields[field] !== undefined && typeof fields[field] !== 'string') delete fields[field]
  }
  if (fields.name === 'sysName Not Set') delete fields.name
  if (typeof fields.ipAddress === 'string' && isIP(fields.ipAddress) === 0) delete fields.ipAddress
  if (typeof fields.gatewayAddress === 'string' && isIP(fields.gatewayAddress) === 0)
    delete fields.gatewayAddress
  if (typeof fields.networkMask === 'string' && isIP(fields.networkMask) === 0)
    delete fields.networkMask
  if (
    fields.osAccuracy !== undefined &&
    (typeof fields.osAccuracy !== 'number' || fields.osAccuracy < 0 || fields.osAccuracy > 100)
  )
    delete fields.osAccuracy
  if (
    fields.status !== undefined &&
    !['maintenance', 'offline', 'online', 'unknown'].includes(String(fields.status))
  )
    delete fields.status
  if (fields.lastSeen !== undefined && Number.isNaN(Date.parse(String(fields.lastSeen))))
    delete fields.lastSeen
  if (Array.isArray(fields.protocols))
    fields.protocols = [
      ...new Set(
        fields.protocols.filter(
          (protocol) => typeof protocol === 'string' && allowedProtocols.has(protocol),
        ),
      ),
    ]
  else delete fields.protocols
  return fields
}

const addTextField = (
  fields: Record<string, unknown>,
  mergeFields: Record<string, unknown>,
  field: string,
  ...values: unknown[]
) => {
  const value = values.find((item) => typeof item === 'string' && item.trim())
  if (typeof value !== 'string') return
  if (fields[field] === undefined) fields[field] = value
  if (typeof mergeFields[field] !== 'string' || !mergeFields[field].trim())
    mergeFields[field] = value
}

const siemensOrderNumber = /^\d[A-Z0-9]{3} [A-Z0-9]+(?:-[A-Z0-9]+)+$/

/** Siemens device descriptions: "Siemens, <family>, <model>, <order number>, HW: …, FW: …". */
const siemensDescriptionFields = (value: unknown) => {
  if (typeof value !== 'string') return
  const parts = value.split(',').map((part) => part.trim())
  if (!/^siemens(?: ag)?$/i.test(parts[0] || '') || parts.length < 3) return
  const orderIndex = parts.findIndex((part) => siemensOrderNumber.test(part))
  const fields: Record<string, string> = {
    description: value,
    productFamily: parts[1],
    vendor: parts[0],
  }
  const model = parts[orderIndex > 2 ? orderIndex - 1 : 2]
  if (model) fields.model = model
  if (orderIndex >= 0) fields.orderNumber = parts[orderIndex]
  for (const part of parts) {
    const match = /^(HW|FW|SW):\s*(.+)$/i.exec(part)
    if (!match) continue
    const revision = match[2].replace(/^Version\s+/i, '').trim()
    fields[
      match[1].toUpperCase() === 'HW'
        ? 'hardwareVersion'
        : match[1].toUpperCase() === 'SW'
          ? 'softwareVersion'
          : 'firmwareVersion'
    ] = revision
  }
  return fields
}

/** Ruckus switch descriptions: "Ruckus Wireless, Inc. <model>, IronWare Version <version> ...". */
const ruckusDescriptionFields = (value: unknown) => {
  if (typeof value !== 'string') return
  const match = /^(Ruckus Wireless(?:,?\s+Inc\.?)?)\s+([^,]+),\s+IronWare Version\s+(\S+)/i.exec(
    value,
  )
  if (!match) return
  return {
    description: value,
    firmwareVersion: match[3],
    model: match[2].trim(),
    vendor: match[1],
  }
}

const descriptionParsers = [siemensDescriptionFields, ruckusDescriptionFields]

const descriptionFields = (value: unknown) => {
  for (const parser of descriptionParsers) {
    const fields = parser(value)
    if (fields) return fields
  }
}

const applyDescriptionFields = (
  fields: Record<string, unknown>,
  mergeFields: Record<string, unknown>,
  value: unknown,
) => {
  for (const [field, item] of Object.entries(descriptionFields(value) || {}))
    addTextField(fields, mergeFields, field, item)
}

const microOtterDiscoveryFields = new Set([
  'ipAddress',
  'lastSeen',
  'macAddress',
  'networkAdapterVendor',
  'protocols',
  'status',
])

const isDiscoveryOnlyMicroOtter = (raw: Record<string, unknown>) =>
  raw.inventoryCollected === false || raw.authenticated === false

const microOtterDiscoveryWarning = (
  raw: Record<string, unknown>,
  fields: Record<string, unknown>,
  ipAddress: string,
  macAddress: string,
): string => {
  const target =
    ipAddress && macAddress
      ? `${ipAddress} (${macAddress})`
      : ipAddress || macAddress || text(raw.endpoint) || 'unknown target'
  const authMode = text(raw.authMode)
  const reason = (
    text(fields.summary) ||
    (authMode === 'password'
      ? 'password authentication failed or is not configured'
      : authMode === 'mtls_pq'
        ? 'mTLS authentication failed or is not configured'
        : raw.authenticated === false
          ? 'authentication failed or is required'
          : 'host inventory was not collected')
  ).replace(/\.+$/, '')
  const hint =
    authMode === 'password'
      ? ' Configure Micro-Otter password credentials for this scan and re-scan to collect host inventory.'
      : authMode === 'mtls_pq'
        ? ' Configure Micro-Otter mTLS client credentials for this scan and re-scan to collect host inventory.'
        : ''
  return `Micro-Otter inventory was not collected for ${target}: ${reason}.${hint}`
}

export const parseOTserverOtter = (input: string): ImportResult => {
  if (Buffer.byteLength(input, 'utf8') > MAX_OTTER_IMPORT_FILE_SIZE)
    throw new Error('Otter JSON exceeds the 500 MiB import limit.')
  let parsed: unknown
  try {
    parsed = JSON.parse(input)
  } catch {
    throw new Error('The uploaded file is not valid JSON.')
  }
  rejectSecrets(parsed)
  const root = record(parsed)
  if (root.format !== 'otserver-scan' || root.schemaVersion !== 2) {
    throw new Error(
      'Unsupported Otter file. Expected otserver-scan schemaVersion 2. Run a new scan with OTserver Otter.',
    )
  }
  const scanner = record(root.scanner)
  const scan = record(root.scan)
  if (
    typeof scanner.name !== 'string' ||
    !scanner.name.trim() ||
    typeof scanner.version !== 'string' ||
    !scanner.version.trim() ||
    typeof scan.id !== 'string' ||
    !uuidPattern.test(scan.id)
  ) {
    throw new Error('Otter and scan metadata are required.')
  }
  const selectedInterface = record(scan.interface)
  if (
    !isDateTime(scan.startedAt) ||
    !isDateTime(scan.finishedAt) ||
    !Array.isArray(scan.targets) ||
    !scan.targets.length ||
    scan.targets.some((target) => typeof target !== 'string' || !target.trim()) ||
    typeof selectedInterface.id !== 'string' ||
    !selectedInterface.id.trim() ||
    typeof selectedInterface.name !== 'string' ||
    !selectedInterface.name.trim() ||
    (selectedInterface.addresses !== undefined && !isStringList(selectedInterface.addresses))
  )
    throw new Error('Otter scan metadata is invalid.')
  if (
    !Array.isArray(root.devices) ||
    !Array.isArray(root.links) ||
    !Array.isArray(root.unresolved) ||
    !isStringList(root.warnings) ||
    !isStringList(root.errors)
  )
    throw new Error(
      'Otter devices, links, unresolved observations, warnings, and errors are invalid.',
    )

  const countInventory = inventorySizeBudget()
  const identities = new Set<string>()
  const unresolved: unknown[] = []
  const importWarnings: string[] = []
  const assets = array(root.devices).flatMap((entry, index): ImportedAsset[] => {
    const device = record(entry)
    const identity = mac(device.macAddress, `devices[${index}].macAddress`)
    if (
      !isStringList(device.macAddresses) ||
      !isStringList(device.ipAddresses) ||
      !Array.isArray(device.observations) ||
      !Array.isArray(device.interfaces) ||
      !Array.isArray(device.ports)
    )
      throw new Error(`devices[${index}] is missing required arrays.`)
    for (const [macIndex, value] of device.macAddresses.entries())
      mac(value, `devices[${index}].macAddresses[${macIndex}]`)
    for (const [field, values] of [
      ['interfaces', device.interfaces],
      ['ports', device.ports],
    ] as const)
      values.forEach((item, itemIndex) => {
        const value = record(item)
        if (
          !isRecord(item) ||
          typeof value.key !== 'string' ||
          !value.key.trim() ||
          typeof value.source !== 'string' ||
          !value.source.trim()
        )
          throw new Error(`devices[${index}].${field}[${itemIndex}] is invalid.`)
      })
    if (identities.has(identity)) throw new Error(`Duplicate device MAC address: ${identity}.`)
    identities.add(identity)
    const inventorySources = new Set<string>()
    const inventoryEndpoints: EndpointEvidence[] = []
    const acceptedWireObservations: Record<string, unknown>[] = []
    const observations = array(device.observations).flatMap(
      (entry, observationIndex): ImportedObservation[] => {
        const observation = record(entry)
        if (
          !isRecord(entry) ||
          typeof observation.source !== 'string' ||
          !isRecord(observation.fields) ||
          !Object.hasOwn(observation, 'raw') ||
          !isStringList(observation.warnings)
        )
          throw new Error(`devices[${index}].observations[${observationIndex}] is invalid.`)
        if (!isDateTime(observation.observedAt))
          throw new Error(
            `devices[${index}].observations[${observationIndex}].observedAt is invalid.`,
          )
        const source =
          typeof observation.source === 'string' && observation.source in sources
            ? observation.source
            : 'unknown'
        const originalFields = record(observation.fields)
        const fields = { ...originalFields }
        const mergeFields = safeFields(originalFields, identity)
        let freshEndpoints: EndpointEvidence[] | undefined
        let inventoryEvidencePath: string | undefined
        let discoveryOnlyMicroOtter = false
        let observationRaw = observation.raw
        const observationWarnings = [...(observation.warnings as string[])]
        if (fields.ipAddress === undefined && typeof observation.ipAddress === 'string')
          fields.ipAddress = observation.ipAddress
        if (fields.macAddress === undefined && typeof observation.macAddress === 'string')
          fields.macAddress = observation.macAddress
        if (fields.macAddress === undefined) fields.macAddress = identity

        const raw = record(observation.raw)
        const serialClaim =
          source === 'profinet-dcp' ||
          source === 'self-report' ||
          source === 'micro-otter' ||
          source === 'mdns'
            ? {}
            : record(raw.serialClaim)
        const physicalEntities = array(raw.physicalEntities).map(record)
        const snmpRoots = physicalEntities.filter(
          (entity) => !text(entity.parentRef) && ['chassis', 'stack'].includes(text(entity.class)),
        )
        const legacySnmpRoots = physicalEntities.filter(
          (entity) => !text(entity.parentRef) && entity.class === undefined,
        )
        const primaryEntity =
          source === 'snmp'
            ? snmpRoots.length === 1
              ? snmpRoots[0]
              : snmpRoots.length === 0 && legacySnmpRoots.length === 1
                ? legacySnmpRoots[0]
                : undefined
            : undefined
        const primarySerialClaim = record(primaryEntity?.serialClaim)
        if (source === 'profinet-dcp' || source === 'snmp') {
          delete fields.serialNumber
          delete mergeFields.serialNumber
        }
        addTextField(
          fields,
          mergeFields,
          'vendor',
          serialClaim.issuer,
          primarySerialClaim.issuer,
          primaryEntity?.manufacturer,
        )
        addTextField(
          fields,
          mergeFields,
          'serialNumber',
          source === 'snmp' ? undefined : serialClaim.original,
          primarySerialClaim.original,
        )
        addTextField(fields, mergeFields, 'name', primaryEntity?.name)
        addTextField(fields, mergeFields, 'description', primaryEntity?.description)
        addTextField(fields, mergeFields, 'model', primaryEntity?.name)
        addTextField(
          fields,
          mergeFields,
          'catalogNumber',
          source === 's7' ? raw.module : undefined,
          source === 's7' ? raw.basicHardware : undefined,
          serialClaim.catalogNumber,
          primaryEntity?.catalogNumber,
          source === 'snmp' && primaryEntity ? raw['1.3.6.1.4.1.4329.6.3.2.1.1.2.0'] : undefined,
        )
        addTextField(
          fields,
          mergeFields,
          'hardwareVersion',
          primaryEntity?.hardwareRevision,
          source === 'snmp' && primaryEntity ? raw['1.3.6.1.4.1.4329.6.3.2.1.1.4.0'] : undefined,
        )
        addTextField(fields, mergeFields, 'firmwareVersion', primaryEntity?.firmwareRevision)
        if (source === 'arp') addTextField(fields, mergeFields, 'vendor', raw.ouiVendor)
        if (source === 'profinet-dcp') {
          const primary = array(raw.pnioRecords)
            .map(record)
            .find(
              (item) =>
                Number(item.api) === 0 &&
                Number(item.slot) === 0 &&
                Number(item.subslot) === 1 &&
                text(item.index).toUpperCase() === '0XAFF0',
            )
          const parsed = record(primary?.parsed)
          const modules = array(raw.pnioRecords).flatMap((item) =>
            array(record(record(item).parsed).im5Data).map(record),
          )
          addTextField(
            fields,
            mergeFields,
            'vendor',
            originalFields.manufacturer,
            parsed.manufacturerName,
          )
          addTextField(
            fields,
            mergeFields,
            'firmwareVersion',
            originalFields.softwareRevision,
            parsed.softwareRevision,
          )
          addTextField(
            fields,
            mergeFields,
            'orderNumber',
            parsed.orderId,
            ...modules.map((module) => module.imOrderId),
          )
          addTextField(
            fields,
            mergeFields,
            'hardwareVersion',
            parsed.hardwareRevision,
            ...modules.map((module) => module.imHardwareRevision),
          )
        }
        if (source === 'micro-otter' || source === 'self-report') {
          const hasEmbeddedInventory =
            Object.hasOwn(raw, 'microOtterInventory') && raw.microOtterInventory !== undefined
          const candidateInventory = hasEmbeddedInventory
            ? raw.microOtterInventory
            : findRawMicroOtterInventory(raw)
          if (source === 'micro-otter' && candidateInventory === undefined) {
            if (!isDiscoveryOnlyMicroOtter(raw)) {
              throw new Error(
                `devices[${index}].observations[${observationIndex}].raw.microOtterInventory is required for micro-otter observations.`,
              )
            }
            discoveryOnlyMicroOtter = true
            for (const field of Object.keys(mergeFields)) {
              if (!microOtterDiscoveryFields.has(field)) delete mergeFields[field]
            }
            const warning = microOtterDiscoveryWarning(
              raw,
              originalFields,
              text(observation.ipAddress) || text(originalFields.ipAddress),
              identity,
            )
            if (!observationWarnings.includes(warning)) observationWarnings.push(warning)
            importWarnings.push(warning)
          }
          if (candidateInventory !== undefined) {
            const path = `devices[${index}].observations[${observationIndex}]`
            inventoryEvidencePath = path
            countInventory(candidateInventory, `${path}.raw.microOtterInventory`)
            const checked = validateMicroOtterInventoryV1(candidateInventory)
            if (!checked.valid) {
              throw new Error(
                `devices[${index}].observations[${observationIndex}].raw.microOtterInventory is invalid: ${checked.error}`,
              )
            }
            const inventory = checked.document
            const currentNetwork = isCurrentMicroOtterSection(inventory, 'network')
            const reportedEndpoints = microOtterEndpointEvidence(inventory, source)
            inventorySources.add(source)
            const observationIP = text(observation.ipAddress) || text(originalFields.ipAddress)
            const transportPeer = text(record(raw.acquisition).transportPeer)
            const primaryIP = transportPeer || observationIP
            const conflictingMAC = [observation.macAddress, originalFields.macAddress].some(
              (value) => typeof value === 'string' && normalizeMAC(value) !== identity,
            )
            if (
              conflictingMAC ||
              (source === 'micro-otter' &&
                (!matchesMicroOtterTarget(inventory, identity, primaryIP) ||
                  (transportPeer && observationIP && transportPeer !== observationIP))) ||
              (source === 'self-report' &&
                (currentNetwork
                  ? !reportedEndpoints.some(({ macAddress }) => macAddress === identity)
                  : normalizeMAC(text(selectedInterface.macAddress)) !== identity))
            ) {
              const unmatched = {
                ...observation,
                warnings: [
                  ...(observation.warnings as string[]),
                  'Host inventory could not be matched to a current interface.',
                ],
              }
              assertOtterObservationFits(unresolvedOtterObservation(unmatched), path)
              unresolved.push(unmatched)
              return []
            }
            const mapped = mapMicroOtterInventoryFields(inventory, {
              primaryIP: primaryIP || undefined,
              primaryMAC: identity,
            })
            const independentFields = ['lastSeen', 'localTimeZone', 'macAddress', 'protocols']
            if (currentNetwork) independentFields.push('networkAdapterVendor')
            for (const field of Object.keys(mergeFields)) {
              if (!independentFields.includes(field)) delete mergeFields[field]
            }
            for (const [field, value] of Object.entries(mapped)) {
              mergeFields[field] = value
            }
            if (
              Object.entries(originalFields).some(
                ([field, value]) => field !== 'protocols' && mergeFields[field] !== value,
              )
            ) {
              observationRaw = { ...raw, microOtterReportedFields: originalFields }
            }
            for (const field of Object.keys(fields)) delete fields[field]
            Object.assign(fields, mergeFields)
            freshEndpoints = reportedEndpoints
            inventoryEndpoints.push(...freshEndpoints)
          }
          const existingProtocols = Array.isArray(mergeFields.protocols)
            ? (mergeFields.protocols as string[])
            : []
          if (!existingProtocols.includes(source)) {
            const nextProtocols = [...existingProtocols, source]
            mergeFields.protocols = nextProtocols
            if (Array.isArray(fields.protocols)) {
              if (!fields.protocols.includes(source))
                fields.protocols = [...fields.protocols, source]
            } else {
              fields.protocols = nextProtocols
            }
          }
        }
        if (!freshEndpoints && !discoveryOnlyMicroOtter)
          applyDescriptionFields(fields, mergeFields, fields.description)
        if (source === 'melsec') {
          if (raw.modelScope === 'destination-module' && fields.destinationModule === undefined) {
            const destinationModule = Object.fromEntries(
              Object.entries({
                vendor: text(raw.vendor),
                model: text(raw.modelName),
                modelCode: text(raw.modelCode),
                productFamily: text(raw.family),
              }).filter(([, value]) => value),
            )
            if (Object.keys(destinationModule).length) fields.destinationModule = destinationModule
          }
          mergeFields.protocols = ['melsec']
          for (const field of Object.keys(mergeFields)) {
            if (!['lastSeen', 'macAddress', 'protocols', 'status'].includes(field))
              delete mergeFields[field]
          }
          if (!Array.isArray(fields.protocols)) fields.protocols = ['melsec']
          else if (!fields.protocols.includes('melsec'))
            fields.protocols = [...fields.protocols, 'melsec']
        }
        const interfaces = array(device.interfaces).flatMap((entry) => {
          const value = record(entry)
          if (!['micro-otter', 'self-report'].includes(text(value.source))) return [entry]
          if (value.source !== source) return []
          if (!freshEndpoints) return [entry]
          const endpoint = freshEndpoints.find(
            (endpoint) =>
              endpoint.interfaceKey === value.key &&
              endpoint.macAddress === normalizeMAC(text(value.macAddress)),
          )
          return endpoint
            ? [{ ...value, ipAddresses: endpoint.addresses.map(({ address }) => address) }]
            : []
        })
        const evidence = {
          fields,
          interfaces,
          ports: array(device.ports),
          raw: observationRaw,
          warnings: observationWarnings,
        }
        const parsed = {
          ...evidence,
          mergeFields,
          observedAt: observation.observedAt,
          quality: sources[source],
          source,
        }
        if (inventoryEvidencePath) {
          assertOtterObservationFits(evidence, inventoryEvidencePath)
          assertOtterObservationFits(unresolvedOtterObservation(parsed), inventoryEvidencePath)
        }
        acceptedWireObservations.push(observation)
        return [parsed]
      },
    )
    if (!observations.length) {
      if (device.observations.length > 0) return []
      throw new Error(`Device ${identity} has no observations.`)
    }
    const preferred = observations.reduce(
      (result, observation) => ({ ...result, ...(observation.mergeFields || observation.fields) }),
      {} as Record<string, unknown>,
    )
    const independentObservations = acceptedWireObservations.filter(
      (observation) => !inventorySources.has(text(observation.source)),
    )
    const deviceDpwsKey = dpwsEndpointReference(acceptedWireObservations)
    const endpoints = inventorySources.size
      ? [
          ...endpointEvidence({
            macAddress: identity,
            macAddresses: [],
            ipAddresses: independentObservations
              .filter((observation) => normalizeMAC(text(observation.macAddress)) === identity)
              .map((observation) => observation.ipAddress),
            interfaces: array(device.interfaces).filter(
              (item) => !inventorySources.has(text(record(item).source)),
            ),
            observations: acceptedWireObservations,
          }).filter(
            (endpoint) =>
              endpoint.interfaceKey ||
              !inventoryEndpoints.some(
                (inventoryEndpoint) => inventoryEndpoint.macAddress === endpoint.macAddress,
              ),
          ),
          ...inventoryEndpoints,
        ]
      : endpointEvidence({ ...device, observations: acceptedWireObservations })
    if (deviceDpwsKey && !endpoints.some(({ interfaceKey }) => interfaceKey === deviceDpwsKey)) {
      endpoints.push({ interfaceKey: deviceDpwsKey, addresses: [], source: 'dpws' })
    }
    return expandPhysicalEvidence({
      ...preferred,
      macAddress: identity,
      name: typeof preferred.name === 'string' && preferred.name ? preferred.name : identity,
      observations,
      endpoints,
      services: serviceEvidence({ ...device, observations: acceptedWireObservations }),
    } as ImportedAsset)
  })

  for (const [index, entry] of array(root.unresolved).entries()) {
    const value = record(entry)
    if (
      !isRecord(entry) ||
      typeof value.source !== 'string' ||
      !isRecord(value.fields) ||
      !Object.hasOwn(value, 'raw') ||
      !isStringList(value.warnings)
    )
      throw new Error(`unresolved[${index}] is invalid.`)
    if (!isDateTime(value.observedAt))
      throw new Error(`unresolved[${index}].observedAt is invalid.`)
    const source =
      typeof value.source === 'string' && value.source in sources ? value.source : 'unknown'
    const unresolvedWarnings = [...(value.warnings as string[])]
    if (source === 'micro-otter' || source === 'self-report') {
      const unresolvedRaw = record(value.raw)
      const unresolvedInventory =
        Object.hasOwn(unresolvedRaw, 'microOtterInventory') &&
        unresolvedRaw.microOtterInventory !== undefined
          ? unresolvedRaw.microOtterInventory
          : findRawMicroOtterInventory(unresolvedRaw)
      if (unresolvedInventory !== undefined) {
        const path = `unresolved[${index}]`
        countInventory(unresolvedInventory, `${path}.raw.microOtterInventory`)
        assertOtterObservationFits(unresolvedOtterObservation(value), path)
        const checked = validateMicroOtterInventoryV1(unresolvedInventory)
        if (!checked.valid)
          throw new Error(
            `unresolved[${index}].raw.microOtterInventory is invalid: ${checked.error}`,
          )
      } else if (source === 'micro-otter' && isDiscoveryOnlyMicroOtter(unresolvedRaw)) {
        const warning = microOtterDiscoveryWarning(
          unresolvedRaw,
          record(value.fields),
          text(value.ipAddress) || text(record(value.fields).ipAddress),
          text(value.macAddress) || text(record(value.fields).macAddress),
        )
        if (!unresolvedWarnings.includes(warning)) unresolvedWarnings.push(warning)
        importWarnings.push(warning)
      }
    }
    const unresolvedFields = safeFields(value.fields, '')
    const unresolvedObservation: ImportedObservation = {
      fields: unresolvedFields,
      observedAt: value.observedAt,
      quality: sources[source],
      source,
      raw: value.raw,
      warnings: unresolvedWarnings,
    }
    const evidence = expandPhysicalEvidence({
      name: 'Unresolved protocol target',
      observations: [unresolvedObservation],
    }).filter((asset) => asset.identity)
    if (evidence.length) {
      assets.push(...evidence)
    } else if (source === 'dpws') {
      const dpwsKey = dpwsEndpointReference([unresolvedObservation])
      const ipAddress =
        text(value.ipAddress) ||
        text(unresolvedFields.ipAddress) ||
        text(record(record(value.raw).subject).ipAddress)
      const validIP = ipAddress && isIP(ipAddress) !== 0 ? ipAddress : undefined
      const subject = record(record(value.raw).subject)
      const subjectValid =
        !Object.keys(subject).length ||
        (subject.kind === 'endpoint' && (!validIP || text(subject.ipAddress) === validIP))
      if (dpwsKey && subjectValid) {
        if (validIP && unresolvedFields.ipAddress === undefined)
          unresolvedFields.ipAddress = validIP
        assets.push({
          ...unresolvedFields,
          name:
            text(unresolvedFields.name) ||
            text(unresolvedFields.model) ||
            text(unresolvedFields.catalogNumber) ||
            dpwsKey,
          endpoints: [
            {
              interfaceKey: dpwsKey,
              addresses: validIP ? [{ address: validIP }] : [],
              source: 'dpws',
            },
          ],
          services: serviceEvidence({ observations: [value] }),
          observations: [unresolvedObservation],
        } as ImportedAsset)
      } else {
        unresolved.push(
          unresolvedWarnings.length !== (value.warnings as string[]).length
            ? { ...value, warnings: unresolvedWarnings }
            : entry,
        )
      }
    } else
      unresolved.push(
        unresolvedWarnings.length !== (value.warnings as string[]).length
          ? { ...value, warnings: unresolvedWarnings }
          : entry,
      )
  }

  const links = array(root.links).map((entry, index): ImportedTopologyLink => {
    const link = record(entry)
    const local = record(link.local)
    const remote = record(link.remote)
    local.macAddress = mac(local.macAddress, `links[${index}].local.macAddress`)
    remote.macAddress = mac(remote.macAddress, `links[${index}].remote.macAddress`)
    if (
      !isRecord(entry) ||
      typeof link.source !== 'string' ||
      !isRecord(link.local) ||
      !isRecord(link.remote) ||
      !Object.hasOwn(link, 'raw')
    )
      throw new Error(`links[${index}] is invalid.`)
    if (!isDateTime(link.observedAt)) throw new Error(`links[${index}].observedAt is invalid.`)
    return {
      local,
      observedAt: link.observedAt,
      raw: link.raw,
      remote,
      source: ['cdp', 'lldp', 'profinet-dcp', 'snmp'].includes(link.source)
        ? link.source
        : 'unknown',
    }
  })

  const assetsByMAC = new Map(assets.map((asset) => [asset.macAddress, asset]))
  for (const link of links) {
    const asset = assetsByMAC.get(text(link.remote.macAddress))
    const description = text(record(link.raw).remoteSystemDescription)
    const fields = descriptionFields(description)
    if (
      !asset ||
      !fields ||
      asset.observations?.some((item) => text(item.fields.description) === description)
    )
      continue
    Object.assign(asset, fields)
    asset.observations = [
      ...(asset.observations as ImportedObservation[]),
      {
        fields,
        mergeFields: fields,
        observedAt: link.observedAt,
        quality: sources[link.source],
        raw: { remoteSystemDescription: description },
        source: link.source,
        warnings: [],
      },
    ]
  }

  return {
    assets,
    links,
    scanMetadata: {
      scan,
      scanner,
      diagnosticCount: (root.warnings as string[]).length + (root.errors as string[]).length,
    },
    sourceVersion: scanner.version,
    unresolved,
    warnings: [
      ...(scan.partial === true && !root.warnings.length && !root.errors.length
        ? ['Otter reported a partial scan.']
        : []),
      ...(root.warnings as string[]),
      ...(root.errors as string[]),
      ...importWarnings,
    ],
  }
}
