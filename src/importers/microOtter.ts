import { isIP } from 'node:net'
import { normalizeMAC } from '../domain/network'
import type { EndpointEvidence } from '../identity/evidence'

import Ajv2020, { type ErrorObject } from 'ajv/dist/2020.js'
import inventorySchema from '../../otserver-otter/micro-otter/contracts/inventory-v1.schema.json'
import type {
  MicroOtterInventoryV1,
  Network,
  Os as MicroOtterOs,
  Security as MicroOtterSecurity,
} from './microOtterInventory.generated'

export type {
  Hardware as MicroOtterHardware,
  MicroOtterInventoryV1,
  Security as MicroOtterSecurity,
  Tpm as MicroOtterTpm,
} from './microOtterInventory.generated'

type MicroOtterNetworkInterface = NonNullable<Network['interfaces']>[number]
export type MicroOtterSoftwareItem = NonNullable<MicroOtterInventoryV1['software']>[number]
type MicroOtterNetworkAddress = NonNullable<MicroOtterNetworkInterface['addresses']>[number]

const uuidPattern = /^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i
const dateTimePattern =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/
const macPattern = /^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/
const isRecord = (value: unknown): value is Record<string, unknown> =>
  Boolean(value && typeof value === 'object' && !Array.isArray(value))

const ajv = new Ajv2020({ ownProperties: true })
ajv.addFormat('uuid', uuidPattern)
ajv.addFormat(
  'date-time',
  (value) => dateTimePattern.test(value) && !Number.isNaN(Date.parse(value)),
)
const validateInventorySchema = ajv.compile<MicroOtterInventoryV1>(inventorySchema)

const inventoryError = ({
  instancePath,
  keyword,
  message,
  params,
  schemaPath,
}: ErrorObject): string => {
  const path = instancePath
    .split('/')
    .slice(1)
    .map((part, index) => {
      const key = part.replaceAll('~1', '/').replaceAll('~0', '~')
      return /^\d+$/.test(key) ? `[${key}]` : `${index ? '.' : ''}${key}`
    })
    .join('')
  if (keyword === 'additionalProperties')
    return `Unexpected property ${path || 'inventory'}.${params.additionalProperty}.`
  if (params.format === 'uuid' || path === 'identity.smbios_uuid') return `${path} must be a UUID.`
  if (params.format === 'date-time' || schemaPath.startsWith('#/$defs/utc_datetime/'))
    return `${path} must be an ISO 8601 date-time.`

  const field =
    keyword === 'required' ? [path, params.missingProperty].filter(Boolean).join('.') : path
  if (field === 'schema' || field === 'schema_version')
    return `${field} must be ${JSON.stringify(inventorySchema.properties[field].const)}.`
  if (field === 'agent' || !field) return `${field || 'Inventory document'} must be an object.`
  if (field === 'agent.id') return 'agent.id must be a UUID.'
  if (field === 'agent.version' || /^software\[\d+\]\.name$/.test(field))
    return `${field} must be a non-empty string.`
  if (field === 'os.family') return 'os.family must be "windows" or "linux".'
  if (field.startsWith('status.')) return `${field} has an invalid collector state.`
  if (
    field.startsWith('overrides.') &&
    field.endsWith('.source') &&
    ['required', 'enum', 'string'].includes(params.type ?? keyword)
  )
    return `${field} must be "static", "file", or "command".`
  if (field.endsWith('.vlan_id') || field.endsWith('.prefix'))
    return `${field} must be an integer from 0 to ${field.endsWith('.prefix') ? 128 : 4095}.`
  if (field.endsWith('.ip') && keyword === 'required') return `${field} must be a string.`
  if (/^network\.(default_gateways|dns_servers)(?:\[\d+\])?$/.test(field))
    return `${field.replace(/\[\d+\]$/, '')} must be an array of strings.`
  if (/^security\.(firewall\.profiles|disk_encryption\.volumes)(?:\[\d+\])?$/.test(field))
    return `${field.replace(/\[\d+\]$/, '')} must be an array of strings or objects.`
  if ((keyword === 'type' && params.type === 'integer') || keyword === 'minimum')
    return `${field} must be a non-negative integer.`
  if (keyword === 'type') {
    const article = ['array', 'object'].includes(params.type) ? 'an' : 'a'
    return `${field} must be ${article} ${params.type}.`
  }
  return `${field} ${message || 'is invalid'}.`
}

/** Validates an untrusted object against the canonical Micro-Otter inventory-v1 contract. */
export const validateMicroOtterInventoryV1 = (
  value: unknown,
): { document: MicroOtterInventoryV1; valid: true } | { error: string; valid: false } => {
  if (!validateInventorySchema(value)) {
    const [error] = validateInventorySchema.errors ?? []
    return { valid: false, error: error ? inventoryError(error) : 'Inventory document is invalid.' }
  }
  if (!value.agent.version.trim())
    return { valid: false, error: 'agent.version must be a non-empty string.' }
  return { valid: true, document: value }
}

/** Looks for an embedded Micro-Otter inventory-v1 document in an observation's raw payload. */
export const findRawMicroOtterInventory = (raw: unknown): unknown => {
  if (!isRecord(raw)) return undefined
  if (isRecord(raw.microOtterInventory)) return raw.microOtterInventory
  if (raw.schema === 'micro-otter.inventory') return raw
  if (isRecord(raw.inventory) && raw.inventory.schema === 'micro-otter.inventory')
    return raw.inventory
  return undefined
}

/** Extracts and validates a Micro-Otter inventory-v1 document from an observation's raw payload. */
export const extractMicroOtterInventory = (raw: unknown): MicroOtterInventoryV1 | undefined => {
  const candidate = findRawMicroOtterInventory(raw)
  if (!candidate) return undefined
  const checked = validateMicroOtterInventoryV1(candidate)
  return checked.valid ? checked.document : undefined
}

const ipv4PrefixToMask = (prefix: number): string | undefined => {
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return undefined
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  return [(mask >>> 24) & 0xff, (mask >>> 16) & 0xff, (mask >>> 8) & 0xff, mask & 0xff].join('.')
}

const inferOsVendor = (os: MicroOtterOs): string | undefined => {
  if (os.family === 'windows') return 'Microsoft'
  const distro = (os.distribution || os.name || '').toLowerCase()
  if (distro.includes('ubuntu')) return 'Canonical'
  if (distro.includes('red hat') || distro.includes('rhel') || distro.includes('fedora'))
    return 'Red Hat'
  if (distro.includes('suse') || distro.includes('sles')) return 'SUSE'
  if (distro.includes('debian')) return 'Debian'
  if (distro.includes('alpine')) return 'Alpine Linux'
  if (distro.includes('rocky')) return 'Rocky Enterprise Software Foundation'
  if (distro.includes('alma')) return 'AlmaLinux OS Foundation'
  return undefined
}

const composeOsVersion = (os: MicroOtterOs): string | undefined => {
  const base = os.version?.trim()
  const buildParts = [os.build?.trim(), os.revision?.trim()].filter(Boolean).join('.')
  const kernel = os.kernel_version?.trim()
  if (os.family === 'windows') {
    if (base && buildParts) return `${base} (Build ${buildParts})`
    return base || (buildParts ? `Build ${buildParts}` : undefined)
  }
  if (base && kernel) return `${base} (Linux ${kernel})`
  if (base) return base
  if (kernel) return `Linux ${kernel}`
  return buildParts || undefined
}

const summarizeEndpointProtection = (security?: MicroOtterSecurity): string | undefined => {
  const software = security?.security_software
  if (!software?.length) return undefined
  const parts = software
    .map((item) => {
      const name = item.name?.trim()
      if (!name) return ''
      const qualifiers = [
        item.version?.trim() || '',
        item.enabled === true ? 'enabled' : item.enabled === false ? 'disabled' : '',
        item.up_to_date === true ? 'up to date' : item.up_to_date === false ? 'out of date' : '',
        item.status?.trim() || '',
      ].filter(Boolean)
      return qualifiers.length ? `${name} (${qualifiers.join(', ')})` : name
    })
    .filter(Boolean)
  return parts.length ? parts.join('; ') : undefined
}

export const isCurrentMicroOtterSection = (
  inventory: MicroOtterInventoryV1,
  section: keyof NonNullable<MicroOtterInventoryV1['status']>,
) => {
  const state = inventory.status?.[section]
  return state === undefined || state === 'ok' || state === 'partial'
}

const inventorySections = [
  'identity',
  'hardware',
  'os',
  'network',
  'software',
  'security',
  'custom',
] as const
export type MicroOtterLastSuccess = Partial<Record<(typeof inventorySections)[number], string>>

export const extractMicroOtterLastSuccess = (raw: unknown): MicroOtterLastSuccess => {
  if (!isRecord(raw) || !isRecord(raw.microOtterLastSuccess)) return {}
  const lastSuccess: MicroOtterLastSuccess = {}
  for (const section of inventorySections) {
    const value = raw.microOtterLastSuccess[section]
    if (
      typeof value === 'string' &&
      dateTimePattern.test(value) &&
      !Number.isNaN(Date.parse(value))
    )
      lastSuccess[section] = value
  }
  return lastSuccess
}

const interfaceMAC = (iface: MicroOtterNetworkInterface): string | undefined => {
  const mac = normalizeMAC(iface.mac || '')
  if (!macPattern.test(mac) || mac === '00:00:00:00:00:00' || parseInt(mac.slice(0, 2), 16) & 1)
    return undefined
  return mac
}

const hostInterfaces = (network: Network | undefined) =>
  network?.interfaces?.filter(
    (iface) => iface.type?.toLowerCase() !== 'loopback' && !/^lo(?::|$)/i.test(iface.name || ''),
  ) || []

const addressKey = (ip: string) =>
  isIP(ip) === 6 ? new URL(`http://[${ip.split('%')[0]}]/`).hostname : ip

const usableInterfaceAddress = (ip: string) =>
  isIP(ip) !== 0 && !/^127\./.test(ip) && addressKey(ip) !== '[::1]'

const selectMicroOtterInterface = (
  interfaces: MicroOtterNetworkInterface[] | undefined,
  primaryMAC?: string,
  primaryIP?: string,
): MicroOtterNetworkInterface | undefined => {
  if (!interfaces?.length) return undefined
  if (primaryIP || primaryMAC) {
    const matches = primaryIP
      ? interfaces.filter((iface) =>
          iface.addresses?.some(({ ip }) => addressKey(ip) === addressKey(primaryIP)),
        )
      : interfaces.filter((iface) => interfaceMAC(iface) === normalizeMAC(primaryMAC || ''))
    const match = matches.length === 1 ? matches[0] : undefined
    return match && (!primaryMAC || interfaceMAC(match) === normalizeMAC(primaryMAC))
      ? match
      : undefined
  }
  return (
    interfaces.find(
      (iface) =>
        !iface.virtual &&
        iface.type !== 'loopback' &&
        iface.addresses?.some((addr) => isIP(addr.ip) === 4),
    ) || interfaces[0]
  )
}

export const matchesMicroOtterTarget = (
  inventory: MicroOtterInventoryV1,
  mac: string,
  ip: string,
) =>
  isCurrentMicroOtterSection(inventory, 'network') &&
  usableInterfaceAddress(ip) &&
  Boolean(selectMicroOtterInterface(hostInterfaces(inventory.network), mac, ip))

const ipv4Number = (address: string) =>
  address.split('.').reduce((value, octet) => (value << 8) | Number(octet), 0)

const interfaceGateway = (gateways: string[] | undefined, address: MicroOtterNetworkAddress) => {
  const mask = isIP(address.ip) === 4 ? ipv4PrefixToMask(address.prefix) : undefined
  if (!mask) return undefined
  const subnetMask = ipv4Number(mask)
  return gateways?.find(
    (gateway) =>
      isIP(gateway) === 4 &&
      (ipv4Number(gateway) & subnetMask) === (ipv4Number(address.ip) & subnetMask),
  )
}

/** Maps a validated Micro-Otter inventory-v1 document into OTserver's descriptive asset fields. */
export const mapMicroOtterInventoryFields = (
  inventory: MicroOtterInventoryV1,
  options?: { primaryIP?: string; primaryMAC?: string },
): Record<string, unknown> => {
  const mapped: Record<string, unknown> = { status: 'online' }
  const hardware = isCurrentMicroOtterSection(inventory, 'hardware')
    ? inventory.hardware
    : undefined
  const identity = isCurrentMicroOtterSection(inventory, 'identity')
    ? inventory.identity
    : undefined
  const network = isCurrentMicroOtterSection(inventory, 'network') ? inventory.network : undefined
  const os = isCurrentMicroOtterSection(inventory, 'os') ? inventory.os : undefined
  const security = isCurrentMicroOtterSection(inventory, 'security')
    ? inventory.security
    : undefined

  if (identity) {
    const shortName = identity.hostname?.trim()
    const fqdn = identity.fqdn?.trim()
    if (shortName || fqdn) mapped.name = shortName || fqdn
    if (fqdn || shortName) mapped.hostname = fqdn || shortName
    if (identity.manufacturer?.trim()) mapped.vendor = identity.manufacturer.trim()
    if (identity.model?.trim()) mapped.model = identity.model.trim()
    // SMBIOS/DMI serial remains descriptive only; never minted into asset-identifiers keys.
    if (identity.serial_number?.trim()) mapped.serialNumber = identity.serial_number.trim()
    if (identity.sku?.trim()) mapped.partNumber = identity.sku.trim()
    if (identity.hypervisor?.trim()) mapped.hypervisor = identity.hypervisor.trim()
  }

  if (hardware?.bios?.version?.trim()) mapped.firmwareVersion = hardware.bios.version.trim()

  if (os) {
    const osName =
      os.name?.trim() ||
      [os.distribution?.trim(), os.edition?.trim(), os.version?.trim()].filter(Boolean).join(' ')
    if (osName) mapped.operatingSystem = osName
    const osVersion = composeOsVersion(os)
    if (osVersion) mapped.operatingSystemVersion = osVersion
    const osVendor = inferOsVendor(os)
    if (osVendor) mapped.operatingSystemVendor = osVendor
    mapped.osAccuracy = 100
  }

  const descriptionParts = [
    os?.family === 'windows' ? 'Windows' : os?.family === 'linux' ? 'Linux' : undefined,
    os?.architecture || hardware?.cpu?.architecture,
    identity?.asset_type?.replaceAll('_', ' ') || 'host',
  ].filter(Boolean)
  if (descriptionParts.length > 1) mapped.description = descriptionParts.join(' ')

  if (network) {
    const interfaces = hostInterfaces(network)
    const primary = selectMicroOtterInterface(interfaces, options?.primaryMAC, options?.primaryIP)
    const ipv4 = primary?.addresses?.find(
      ({ ip }) =>
        (!options?.primaryIP || ip === options.primaryIP) &&
        isIP(ip) === 4 &&
        usableInterfaceAddress(ip) &&
        selectMicroOtterInterface(interfaces, undefined, ip) === primary,
    )
    if (ipv4) {
      mapped.ipAddress = ipv4.ip
      const mask = ipv4PrefixToMask(ipv4.prefix)
      if (mask) mapped.networkMask = mask
      const gateway = interfaceGateway(network.default_gateways, ipv4)
      if (gateway) mapped.gatewayAddress = gateway
    }
  }

  const endpointProtection = summarizeEndpointProtection(security)
  if (endpointProtection) mapped.endpointProtection = endpointProtection

  return mapped
}

/** Builds endpoint evidence from a Micro-Otter network section for interfaces carrying valid MACs. */
export const microOtterEndpointEvidence = (
  inventory: MicroOtterInventoryV1,
  source: string,
): EndpointEvidence[] => {
  if (!isCurrentMicroOtterSection(inventory, 'network')) return []
  const interfaces = hostInterfaces(inventory.network)
  if (!interfaces?.length) return []
  const endpoints: EndpointEvidence[] = []
  const owners = new Map<string, number>()
  for (const iface of interfaces) {
    const ips = new Set(
      (iface.addresses || [])
        .filter(({ ip }) => usableInterfaceAddress(ip))
        .map(({ ip }) => addressKey(ip)),
    )
    for (const ip of ips) owners.set(ip, (owners.get(ip) || 0) + 1)
  }
  for (const iface of interfaces) {
    const normalizedMAC = interfaceMAC(iface)
    if (!normalizedMAC) continue
    const addresses = (iface.addresses || [])
      .filter(({ ip }) => usableInterfaceAddress(ip) && owners.get(addressKey(ip)) === 1)
      .map((addr) => {
        const gateway = interfaceGateway(inventory.network?.default_gateways, addr)
        const mask = isIP(addr.ip) === 4 ? ipv4PrefixToMask(addr.prefix) : undefined
        return {
          address: addr.ip,
          ...(mask ? { networkMask: mask } : {}),
          ...(gateway ? { gatewayAddress: gateway } : {}),
        }
      })
    endpoints.push({
      macAddress: normalizedMAC,
      ...(iface.name?.trim()
        ? { interfaceKey: `${source}:${iface.name.trim()}`, name: iface.name.trim() }
        : {}),
      addresses,
      source,
    })
  }
  return endpoints
}
