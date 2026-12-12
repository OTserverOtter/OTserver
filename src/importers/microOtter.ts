import { isIP } from 'node:net'
import { normalizeMAC } from '../domain/network'
import type { EndpointEvidence } from '../identity/evidence'

export type MicroOtterCollectorState =
  'disabled' | 'error' | 'ok' | 'partial' | 'pending' | 'stale' | 'unsupported'

export type MicroOtterTpm = {
  enabled?: boolean
  manufacturer?: string
  present?: boolean
  version?: string
}

export type MicroOtterAgent = {
  id: string
  version: string
}

export type MicroOtterIdentity = {
  asset_tag?: string
  asset_type?: string
  fqdn?: string
  hostname?: string
  hypervisor?: string
  manufacturer?: string
  model?: string
  serial_number?: string
  sku?: string
  smbios_uuid?: string
  virtualized?: boolean
}

export type MicroOtterHardware = {
  bios?: {
    manufacturer?: string
    release_date?: string
    version?: string
  }
  cpu?: {
    architecture?: string
    cores?: number
    manufacturer?: string
    model?: string
    threads?: number
  }
  graphics?: Array<{
    manufacturer?: string
    memory_bytes?: number
    model?: string
  }>
  memory_bytes?: number
  memory_modules?: Array<{
    capacity_bytes?: number
    manufacturer?: string
    part_number?: string
    serial_number?: string
    speed_mhz?: number
    type?: string
  }>
  motherboard?: {
    manufacturer?: string
    model?: string
    serial_number?: string
  }
  storage?: Array<{
    capacity_bytes?: number
    device?: string
    manufacturer?: string
    model?: string
    serial_number?: string
    type?: string
  }>
  tpm?: MicroOtterTpm
}

export type MicroOtterOs = {
  architecture?: string
  build?: string
  distribution?: string
  edition?: string
  family?: 'linux' | 'windows'
  install_date?: string
  kernel_version?: string
  last_boot_time?: string
  name?: string
  revision?: string
  version?: string
}

export type MicroOtterNetworkAddress = {
  ip: string
  prefix: number
}

export type MicroOtterNetworkInterface = {
  addresses?: MicroOtterNetworkAddress[]
  description?: string
  mac?: string
  name?: string
  speed_mbps?: number
  status?: string
  type?: string
  virtual?: boolean
  vlan_id?: number
}

export type MicroOtterNetwork = {
  default_gateways?: string[]
  dns_servers?: string[]
  interfaces?: MicroOtterNetworkInterface[]
}

export type MicroOtterSoftwareItem = {
  architecture?: string
  install_date?: string
  manager?: string
  name: string
  package_id?: string
  purl?: string
  scope?: string
  source?: string
  vendor?: string
  version?: string
}

export type MicroOtterSecuritySoftware = {
  enabled?: boolean
  name?: string
  status?: string
  type?: string
  up_to_date?: boolean
  vendor?: string
  version?: string
  [key: string]: unknown
}

export type MicroOtterSecurity = {
  disk_encryption?: {
    enabled?: boolean
    status?: string
    volumes?: Array<Record<string, unknown> | string>
  }
  firewall?: {
    enabled?: boolean
    profiles?: Array<Record<string, unknown> | string>
    status?: string
  }
  os_updates?: {
    installed_count?: number
    last_checked?: string
    pending_count?: number
  }
  secure_boot?: boolean
  security_software?: MicroOtterSecuritySoftware[]
  tpm?: MicroOtterTpm
}

export type MicroOtterOverride = {
  original_value?: unknown
  source: 'command' | 'file' | 'static'
}

export type MicroOtterStatus = {
  custom?: MicroOtterCollectorState
  hardware?: MicroOtterCollectorState
  identity?: MicroOtterCollectorState
  network?: MicroOtterCollectorState
  os?: MicroOtterCollectorState
  security?: MicroOtterCollectorState
  software?: MicroOtterCollectorState
}

export type MicroOtterInventoryV1 = {
  agent: MicroOtterAgent
  custom?: Record<string, unknown>
  hardware?: MicroOtterHardware
  identity?: MicroOtterIdentity
  network?: MicroOtterNetwork
  os?: MicroOtterOs
  overrides?: Record<string, MicroOtterOverride>
  schema: 'micro-otter.inventory'
  schema_version: 1
  security?: MicroOtterSecurity
  software?: MicroOtterSoftwareItem[]
  status?: MicroOtterStatus
}

const uuidPattern = /^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i
const dateTimePattern =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/
const macPattern = /^(?:[0-9A-F]{2}:){5}[0-9A-F]{2}$/

const collectorStates = new Set<string>([
  'ok',
  'partial',
  'disabled',
  'unsupported',
  'error',
  'stale',
  'pending',
])
const overrideSources = new Set<string>(['static', 'file', 'command'])
const osFamilies = new Set<string>(['windows', 'linux'])

const isRecord = (value: unknown): value is Record<string, unknown> =>
  Boolean(value && typeof value === 'object' && !Array.isArray(value))
const isString = (value: unknown): value is string => typeof value === 'string'
const isNonEmptyString = (value: unknown): value is string =>
  typeof value === 'string' && value.length > 0
const isBoolean = (value: unknown): value is boolean => typeof value === 'boolean'
const isNonNegInt = (value: unknown): value is number =>
  typeof value === 'number' && Number.isInteger(value) && value >= 0
const isUuid = (value: unknown): value is string =>
  typeof value === 'string' && uuidPattern.test(value)
const isDateTime = (value: unknown): value is string =>
  typeof value === 'string' && dateTimePattern.test(value) && !Number.isNaN(Date.parse(value))

const checkAllowedKeys = (
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  path: string,
): string | null => {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) return `Unexpected property ${path}.${key}.`
  }
  return null
}

const checkOptionalStrings = (
  obj: Record<string, unknown>,
  keys: readonly string[],
  path: string,
): string | null => {
  for (const key of keys) {
    if (obj[key] !== undefined && !isString(obj[key])) return `${path}.${key} must be a string.`
  }
  return null
}

const checkTpm = (value: unknown, path: string): string | null => {
  if (!isRecord(value)) return `${path} must be an object.`
  const err = checkAllowedKeys(
    value,
    new Set(['present', 'enabled', 'version', 'manufacturer']),
    path,
  )
  if (err) return err
  if (value.present !== undefined && !isBoolean(value.present))
    return `${path}.present must be a boolean.`
  if (value.enabled !== undefined && !isBoolean(value.enabled))
    return `${path}.enabled must be a boolean.`
  return checkOptionalStrings(value, ['version', 'manufacturer'], path)
}

const rootKeys = new Set([
  'schema',
  'schema_version',
  'agent',
  'identity',
  'hardware',
  'os',
  'network',
  'software',
  'security',
  'custom',
  'overrides',
  'status',
])
const agentKeys = new Set(['version', 'id'])
const identityKeys = new Set([
  'hostname',
  'fqdn',
  'manufacturer',
  'model',
  'serial_number',
  'smbios_uuid',
  'sku',
  'asset_tag',
  'asset_type',
  'virtualized',
  'hypervisor',
])
const hardwareKeys = new Set([
  'cpu',
  'memory_bytes',
  'memory_modules',
  'motherboard',
  'bios',
  'storage',
  'graphics',
  'tpm',
])
const cpuKeys = new Set(['manufacturer', 'model', 'architecture', 'cores', 'threads'])
const memModuleKeys = new Set([
  'capacity_bytes',
  'manufacturer',
  'part_number',
  'serial_number',
  'speed_mhz',
  'type',
])
const motherboardKeys = new Set(['manufacturer', 'model', 'serial_number'])
const biosKeys = new Set(['manufacturer', 'version', 'release_date'])
const storageKeys = new Set([
  'device',
  'manufacturer',
  'model',
  'serial_number',
  'type',
  'capacity_bytes',
])
const graphicsKeys = new Set(['manufacturer', 'model', 'memory_bytes'])
const osKeys = new Set([
  'family',
  'name',
  'distribution',
  'edition',
  'version',
  'build',
  'revision',
  'kernel_version',
  'architecture',
  'install_date',
  'last_boot_time',
])
const networkKeys = new Set(['interfaces', 'default_gateways', 'dns_servers'])
const ifaceKeys = new Set([
  'name',
  'description',
  'type',
  'mac',
  'addresses',
  'status',
  'virtual',
  'speed_mbps',
  'vlan_id',
])
const addrKeys = new Set(['ip', 'prefix'])
const softwareKeys = new Set([
  'name',
  'version',
  'vendor',
  'package_id',
  'manager',
  'architecture',
  'install_date',
  'scope',
  'purl',
  'source',
])
const securityKeys = new Set([
  'secure_boot',
  'tpm',
  'firewall',
  'disk_encryption',
  'security_software',
  'os_updates',
])
const firewallKeys = new Set(['enabled', 'status', 'profiles'])
const diskEncryptionKeys = new Set(['enabled', 'status', 'volumes'])
const osUpdatesKeys = new Set(['last_checked', 'pending_count', 'installed_count'])
const overrideEntryKeys = new Set(['source', 'original_value'])
const statusKeys = new Set([
  'identity',
  'hardware',
  'os',
  'network',
  'software',
  'security',
  'custom',
])

const validateIdentity = (value: unknown): string | null => {
  if (!isRecord(value)) return 'identity must be an object.'
  const err =
    checkAllowedKeys(value, identityKeys, 'identity') ||
    checkOptionalStrings(
      value,
      [
        'hostname',
        'fqdn',
        'manufacturer',
        'model',
        'serial_number',
        'sku',
        'asset_tag',
        'asset_type',
        'hypervisor',
      ],
      'identity',
    )
  if (err) return err
  if (value.smbios_uuid !== undefined && !isUuid(value.smbios_uuid))
    return 'identity.smbios_uuid must be a UUID.'
  if (value.virtualized !== undefined && !isBoolean(value.virtualized))
    return 'identity.virtualized must be a boolean.'
  return null
}

const validateHardware = (value: unknown): string | null => {
  if (!isRecord(value)) return 'hardware must be an object.'
  const err = checkAllowedKeys(value, hardwareKeys, 'hardware')
  if (err) return err
  if (value.cpu !== undefined) {
    if (!isRecord(value.cpu)) return 'hardware.cpu must be an object.'
    const cpuErr =
      checkAllowedKeys(value.cpu, cpuKeys, 'hardware.cpu') ||
      checkOptionalStrings(value.cpu, ['manufacturer', 'model', 'architecture'], 'hardware.cpu')
    if (cpuErr) return cpuErr
    if (value.cpu.cores !== undefined && !isNonNegInt(value.cpu.cores))
      return 'hardware.cpu.cores must be a non-negative integer.'
    if (value.cpu.threads !== undefined && !isNonNegInt(value.cpu.threads))
      return 'hardware.cpu.threads must be a non-negative integer.'
  }
  if (value.memory_bytes !== undefined && !isNonNegInt(value.memory_bytes))
    return 'hardware.memory_bytes must be a non-negative integer.'
  if (value.memory_modules !== undefined) {
    if (!Array.isArray(value.memory_modules)) return 'hardware.memory_modules must be an array.'
    for (const [i, item] of value.memory_modules.entries()) {
      if (!isRecord(item)) return `hardware.memory_modules[${i}] must be an object.`
      const itemErr =
        checkAllowedKeys(item, memModuleKeys, `hardware.memory_modules[${i}]`) ||
        checkOptionalStrings(
          item,
          ['manufacturer', 'part_number', 'serial_number', 'type'],
          `hardware.memory_modules[${i}]`,
        )
      if (itemErr) return itemErr
      if (item.capacity_bytes !== undefined && !isNonNegInt(item.capacity_bytes))
        return `hardware.memory_modules[${i}].capacity_bytes must be a non-negative integer.`
      if (item.speed_mhz !== undefined && !isNonNegInt(item.speed_mhz))
        return `hardware.memory_modules[${i}].speed_mhz must be a non-negative integer.`
    }
  }
  if (value.motherboard !== undefined) {
    if (!isRecord(value.motherboard)) return 'hardware.motherboard must be an object.'
    const mbErr =
      checkAllowedKeys(value.motherboard, motherboardKeys, 'hardware.motherboard') ||
      checkOptionalStrings(
        value.motherboard,
        ['manufacturer', 'model', 'serial_number'],
        'hardware.motherboard',
      )
    if (mbErr) return mbErr
  }
  if (value.bios !== undefined) {
    if (!isRecord(value.bios)) return 'hardware.bios must be an object.'
    const biosErr =
      checkAllowedKeys(value.bios, biosKeys, 'hardware.bios') ||
      checkOptionalStrings(value.bios, ['manufacturer', 'version', 'release_date'], 'hardware.bios')
    if (biosErr) return biosErr
  }
  if (value.storage !== undefined) {
    if (!Array.isArray(value.storage)) return 'hardware.storage must be an array.'
    for (const [i, item] of value.storage.entries()) {
      if (!isRecord(item)) return `hardware.storage[${i}] must be an object.`
      const itemErr =
        checkAllowedKeys(item, storageKeys, `hardware.storage[${i}]`) ||
        checkOptionalStrings(
          item,
          ['device', 'manufacturer', 'model', 'serial_number', 'type'],
          `hardware.storage[${i}]`,
        )
      if (itemErr) return itemErr
      if (item.capacity_bytes !== undefined && !isNonNegInt(item.capacity_bytes))
        return `hardware.storage[${i}].capacity_bytes must be a non-negative integer.`
    }
  }
  if (value.graphics !== undefined) {
    if (!Array.isArray(value.graphics)) return 'hardware.graphics must be an array.'
    for (const [i, item] of value.graphics.entries()) {
      if (!isRecord(item)) return `hardware.graphics[${i}] must be an object.`
      const itemErr =
        checkAllowedKeys(item, graphicsKeys, `hardware.graphics[${i}]`) ||
        checkOptionalStrings(item, ['manufacturer', 'model'], `hardware.graphics[${i}]`)
      if (itemErr) return itemErr
      if (item.memory_bytes !== undefined && !isNonNegInt(item.memory_bytes))
        return `hardware.graphics[${i}].memory_bytes must be a non-negative integer.`
    }
  }
  if (value.tpm !== undefined) {
    const tpmErr = checkTpm(value.tpm, 'hardware.tpm')
    if (tpmErr) return tpmErr
  }
  return null
}

const validateOs = (value: unknown): string | null => {
  if (!isRecord(value)) return 'os must be an object.'
  const err =
    checkAllowedKeys(value, osKeys, 'os') ||
    checkOptionalStrings(
      value,
      [
        'name',
        'distribution',
        'edition',
        'version',
        'build',
        'revision',
        'kernel_version',
        'architecture',
      ],
      'os',
    )
  if (err) return err
  if (value.family !== undefined && (!isString(value.family) || !osFamilies.has(value.family)))
    return 'os.family must be "windows" or "linux".'
  if (value.install_date !== undefined && !isDateTime(value.install_date))
    return 'os.install_date must be an ISO 8601 date-time.'
  if (value.last_boot_time !== undefined && !isDateTime(value.last_boot_time))
    return 'os.last_boot_time must be an ISO 8601 date-time.'
  return null
}

const validateNetwork = (value: unknown): string | null => {
  if (!isRecord(value)) return 'network must be an object.'
  const err = checkAllowedKeys(value, networkKeys, 'network')
  if (err) return err
  if (value.interfaces !== undefined) {
    if (!Array.isArray(value.interfaces)) return 'network.interfaces must be an array.'
    for (const [i, item] of value.interfaces.entries()) {
      if (!isRecord(item)) return `network.interfaces[${i}] must be an object.`
      const itemErr =
        checkAllowedKeys(item, ifaceKeys, `network.interfaces[${i}]`) ||
        checkOptionalStrings(
          item,
          ['name', 'description', 'type', 'mac', 'status'],
          `network.interfaces[${i}]`,
        )
      if (itemErr) return itemErr
      if (item.virtual !== undefined && !isBoolean(item.virtual))
        return `network.interfaces[${i}].virtual must be a boolean.`
      if (item.speed_mbps !== undefined && !isNonNegInt(item.speed_mbps))
        return `network.interfaces[${i}].speed_mbps must be a non-negative integer.`
      if (item.vlan_id !== undefined && (!isNonNegInt(item.vlan_id) || item.vlan_id > 4095))
        return `network.interfaces[${i}].vlan_id must be an integer from 0 to 4095.`
      if (item.addresses !== undefined) {
        if (!Array.isArray(item.addresses))
          return `network.interfaces[${i}].addresses must be an array.`
        for (const [j, addr] of item.addresses.entries()) {
          if (!isRecord(addr)) return `network.interfaces[${i}].addresses[${j}] must be an object.`
          const addrErr = checkAllowedKeys(
            addr,
            addrKeys,
            `network.interfaces[${i}].addresses[${j}]`,
          )
          if (addrErr) return addrErr
          if (!isString(addr.ip))
            return `network.interfaces[${i}].addresses[${j}].ip must be a string.`
          if (!isNonNegInt(addr.prefix) || addr.prefix > 128)
            return `network.interfaces[${i}].addresses[${j}].prefix must be an integer from 0 to 128.`
        }
      }
    }
  }
  for (const key of ['default_gateways', 'dns_servers'] as const) {
    if (value[key] !== undefined && (!Array.isArray(value[key]) || !value[key].every(isString)))
      return `network.${key} must be an array of strings.`
  }
  return null
}

const validateSoftware = (value: unknown): string | null => {
  if (!Array.isArray(value)) return 'software must be an array.'
  for (const [i, item] of value.entries()) {
    if (!isRecord(item)) return `software[${i}] must be an object.`
    const err =
      checkAllowedKeys(item, softwareKeys, `software[${i}]`) ||
      checkOptionalStrings(
        item,
        ['version', 'vendor', 'package_id', 'manager', 'architecture', 'scope', 'purl', 'source'],
        `software[${i}]`,
      )
    if (err) return err
    if (!isNonEmptyString(item.name)) return `software[${i}].name must be a non-empty string.`
    if (item.install_date !== undefined && !isDateTime(item.install_date))
      return `software[${i}].install_date must be an ISO 8601 date-time.`
  }
  return null
}

const validateSecurity = (value: unknown): string | null => {
  if (!isRecord(value)) return 'security must be an object.'
  const err = checkAllowedKeys(value, securityKeys, 'security')
  if (err) return err
  if (value.secure_boot !== undefined && !isBoolean(value.secure_boot))
    return 'security.secure_boot must be a boolean.'
  if (value.tpm !== undefined) {
    const tpmErr = checkTpm(value.tpm, 'security.tpm')
    if (tpmErr) return tpmErr
  }
  if (value.firewall !== undefined) {
    if (!isRecord(value.firewall)) return 'security.firewall must be an object.'
    const fwErr = checkAllowedKeys(value.firewall, firewallKeys, 'security.firewall')
    if (fwErr) return fwErr
    if (value.firewall.enabled !== undefined && !isBoolean(value.firewall.enabled))
      return 'security.firewall.enabled must be a boolean.'
    if (value.firewall.status !== undefined && !isString(value.firewall.status))
      return 'security.firewall.status must be a string.'
    if (
      value.firewall.profiles !== undefined &&
      (!Array.isArray(value.firewall.profiles) ||
        value.firewall.profiles.some((entry) => !isString(entry) && !isRecord(entry)))
    )
      return 'security.firewall.profiles must be an array of strings or objects.'
  }
  if (value.disk_encryption !== undefined) {
    if (!isRecord(value.disk_encryption)) return 'security.disk_encryption must be an object.'
    const deErr = checkAllowedKeys(
      value.disk_encryption,
      diskEncryptionKeys,
      'security.disk_encryption',
    )
    if (deErr) return deErr
    if (value.disk_encryption.enabled !== undefined && !isBoolean(value.disk_encryption.enabled))
      return 'security.disk_encryption.enabled must be a boolean.'
    if (value.disk_encryption.status !== undefined && !isString(value.disk_encryption.status))
      return 'security.disk_encryption.status must be a string.'
    if (
      value.disk_encryption.volumes !== undefined &&
      (!Array.isArray(value.disk_encryption.volumes) ||
        value.disk_encryption.volumes.some((entry) => !isString(entry) && !isRecord(entry)))
    )
      return 'security.disk_encryption.volumes must be an array of strings or objects.'
  }
  if (value.security_software !== undefined) {
    if (!Array.isArray(value.security_software))
      return 'security.security_software must be an array.'
    for (const [i, item] of value.security_software.entries()) {
      if (!isRecord(item)) return `security.security_software[${i}] must be an object.`
      const itemErr = checkOptionalStrings(
        item,
        ['name', 'type', 'vendor', 'version', 'status'],
        `security.security_software[${i}]`,
      )
      if (itemErr) return itemErr
      if (item.enabled !== undefined && !isBoolean(item.enabled))
        return `security.security_software[${i}].enabled must be a boolean.`
      if (item.up_to_date !== undefined && !isBoolean(item.up_to_date))
        return `security.security_software[${i}].up_to_date must be a boolean.`
    }
  }
  if (value.os_updates !== undefined) {
    if (!isRecord(value.os_updates)) return 'security.os_updates must be an object.'
    const updErr = checkAllowedKeys(value.os_updates, osUpdatesKeys, 'security.os_updates')
    if (updErr) return updErr
    if (value.os_updates.last_checked !== undefined && !isDateTime(value.os_updates.last_checked))
      return 'security.os_updates.last_checked must be an ISO 8601 date-time.'
    if (
      value.os_updates.pending_count !== undefined &&
      !isNonNegInt(value.os_updates.pending_count)
    )
      return 'security.os_updates.pending_count must be a non-negative integer.'
    if (
      value.os_updates.installed_count !== undefined &&
      !isNonNegInt(value.os_updates.installed_count)
    )
      return 'security.os_updates.installed_count must be a non-negative integer.'
  }
  return null
}

/** Validates an untrusted object against the canonical Micro-Otter inventory-v1 contract. */
export const validateMicroOtterInventoryV1 = (
  value: unknown,
): { document: MicroOtterInventoryV1; valid: true } | { error: string; valid: false } => {
  if (!isRecord(value)) return { valid: false, error: 'Inventory document must be an object.' }
  const rootErr = checkAllowedKeys(value, rootKeys, 'inventory')
  if (rootErr) return { valid: false, error: rootErr }
  if (value.schema !== 'micro-otter.inventory')
    return { valid: false, error: 'schema must be "micro-otter.inventory".' }
  if (value.schema_version !== 1) return { valid: false, error: 'schema_version must be 1.' }
  if (!isRecord(value.agent)) return { valid: false, error: 'agent must be an object.' }
  const agentErr = checkAllowedKeys(value.agent, agentKeys, 'agent')
  if (agentErr) return { valid: false, error: agentErr }
  if (!isNonEmptyString(value.agent.version))
    return { valid: false, error: 'agent.version must be a non-empty string.' }
  if (!isUuid(value.agent.id)) return { valid: false, error: 'agent.id must be a UUID.' }

  if (value.identity !== undefined) {
    const err = validateIdentity(value.identity)
    if (err) return { valid: false, error: err }
  }
  if (value.hardware !== undefined) {
    const err = validateHardware(value.hardware)
    if (err) return { valid: false, error: err }
  }
  if (value.os !== undefined) {
    const err = validateOs(value.os)
    if (err) return { valid: false, error: err }
  }
  if (value.network !== undefined) {
    const err = validateNetwork(value.network)
    if (err) return { valid: false, error: err }
  }
  if (value.software !== undefined) {
    const err = validateSoftware(value.software)
    if (err) return { valid: false, error: err }
  }
  if (value.security !== undefined) {
    const err = validateSecurity(value.security)
    if (err) return { valid: false, error: err }
  }
  if (value.custom !== undefined && !isRecord(value.custom))
    return { valid: false, error: 'custom must be an object.' }
  if (value.overrides !== undefined) {
    if (!isRecord(value.overrides)) return { valid: false, error: 'overrides must be an object.' }
    for (const [pathKey, entry] of Object.entries(value.overrides)) {
      if (!isRecord(entry))
        return { valid: false, error: `overrides.${pathKey} must be an object.` }
      const entryErr = checkAllowedKeys(entry, overrideEntryKeys, `overrides.${pathKey}`)
      if (entryErr) return { valid: false, error: entryErr }
      if (!isString(entry.source) || !overrideSources.has(entry.source))
        return {
          valid: false,
          error: `overrides.${pathKey}.source must be "static", "file", or "command".`,
        }
    }
  }
  if (value.status !== undefined) {
    if (!isRecord(value.status)) return { valid: false, error: 'status must be an object.' }
    const statusErr = checkAllowedKeys(value.status, statusKeys, 'status')
    if (statusErr) return { valid: false, error: statusErr }
    for (const [section, state] of Object.entries(value.status)) {
      if (!isString(state) || !collectorStates.has(state))
        return { valid: false, error: `status.${section} has an invalid collector state.` }
    }
  }

  return { valid: true, document: value as unknown as MicroOtterInventoryV1 }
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

const selectPrimaryInterface = (
  interfaces: MicroOtterNetworkInterface[] | undefined,
  primaryMAC?: string,
  primaryIP?: string,
): MicroOtterNetworkInterface | undefined => {
  if (!interfaces?.length) return undefined
  const normalizedTargetMAC = primaryMAC ? normalizeMAC(primaryMAC) : undefined
  if (normalizedTargetMAC) {
    const byMac = interfaces.find(
      (iface) => iface.mac && normalizeMAC(iface.mac) === normalizedTargetMAC,
    )
    if (byMac) return byMac
  }
  if (primaryIP) {
    const byIP = interfaces.find((iface) => iface.addresses?.some((addr) => addr.ip === primaryIP))
    if (byIP) return byIP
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

/** Maps a validated Micro-Otter inventory-v1 document into OTserver's descriptive asset fields. */
export const mapMicroOtterInventoryFields = (
  inventory: MicroOtterInventoryV1,
  options?: { primaryIP?: string; primaryMAC?: string },
): Record<string, unknown> => {
  const mapped: Record<string, unknown> = { status: 'online' }
  const { hardware, identity, network, os, security } = inventory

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
    const primary = selectPrimaryInterface(
      network.interfaces,
      options?.primaryMAC,
      options?.primaryIP,
    )
    const ipv4 =
      primary?.addresses?.find((addr) => addr.ip === options?.primaryIP && isIP(addr.ip) === 4) ||
      primary?.addresses?.find((addr) => isIP(addr.ip) === 4)
    if (ipv4) {
      mapped.ipAddress = ipv4.ip
      const mask = ipv4PrefixToMask(ipv4.prefix)
      if (mask) mapped.networkMask = mask
    }
    const gateway = network.default_gateways?.find((gw) => isIP(gw) !== 0)
    if (gateway) mapped.gatewayAddress = gateway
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
  const interfaces = inventory.network?.interfaces
  if (!interfaces?.length) return []
  const endpoints: EndpointEvidence[] = []
  const defaultGateway = inventory.network?.default_gateways?.find((gw) => isIP(gw) !== 0)
  for (const iface of interfaces) {
    if (iface.type === 'loopback') continue
    const normalizedMAC = iface.mac ? normalizeMAC(iface.mac) : ''
    if (!normalizedMAC || !macPattern.test(normalizedMAC) || normalizedMAC === '00:00:00:00:00:00')
      continue
    const addresses = (iface.addresses || [])
      .filter((addr) => isIP(addr.ip) !== 0)
      .map((addr) => ({
        address: addr.ip,
        ...(isIP(addr.ip) === 4 ? { networkMask: ipv4PrefixToMask(addr.prefix) ?? null } : {}),
        ...(defaultGateway && isIP(addr.ip) === isIP(defaultGateway)
          ? { gatewayAddress: defaultGateway }
          : {}),
      }))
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
