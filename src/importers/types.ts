import type { DataQuality } from './assetQuality'
import type { HardwareIdentity } from '../identity/keys'
import type { EndpointEvidence, ServiceEvidence } from '../identity/evidence'

export type ImportedObservation = {
  fields: Record<string, unknown>
  mergeFields?: Record<string, unknown>
  interfaces?: unknown[]
  observedAt: string
  ports?: unknown[]
  quality: DataQuality
  raw?: unknown
  source: string
  warnings?: string[]
}

export type ImportedAsset = {
  catalogNumber?: string
  partNumber?: string
  orderNumber?: string
  productFamily?: string
  softwareVersion?: string
  versionComponent?: string
  description?: string
  endpointProtection?: string
  gatewayAddress?: string
  hostname?: string
  hypervisor?: string
  ipAddress?: string
  lastSeen?: string
  localTimeZone?: string
  location?: string
  macAddress?: string
  identity?: HardwareIdentity
  endpoints?: EndpointEvidence[]
  services?: ServiceEvidence[]
  componentRef?: string
  parentComponentRef?: string
  slotPath?: string
  observedViaMAC?: string
  model?: string
  name: string
  networkMask?: string
  networkAdapterVendor?: string
  operatingSystem?: string
  operatingSystemVendor?: string
  operatingSystemVersion?: string
  osAccuracy?: number
  firmwareVersion?: string
  hardwareVersion?: string
  protocols?: ImportedProtocol[]
  serialNumber?: string
  status?: 'maintenance' | 'offline' | 'online' | 'unknown'
  vendor?: string
  observations?: ImportedObservation[]
}

export const importedProtocols = [
  'bacnet',
  'beckhoff-ads',
  'cdp',
  'coap',
  'dnp3',
  'dpws',
  'ethernet-ip',
  'http',
  'https',
  'iec61850',
  'ipp',
  'lldp',
  'mdns',
  'melsec',
  'micro-otter',
  'modbus-tcp',
  'mqtt',
  'netbios',
  'niagara-fox',
  'omron-fins',
  'opc-ua',
  'other',
  'profinet',
  'profinet-pnio',
  'rtsp',
  'self-report',
  'smb',
  'ssh',
  's7',
] as const

export type ImportedProtocol = (typeof importedProtocols)[number]

export type ImportedTopologyLink = {
  local: Record<string, unknown>
  observedAt: string
  raw?: unknown
  remote: Record<string, unknown>
  source: string
}

export type ImportResult = {
  assets: ImportedAsset[]
  links?: ImportedTopologyLink[]
  projectName?: string
  scanMetadata?: Record<string, unknown>
  skippedAssets?: number
  sourceVersion?: string
  topologyName?: string
  unresolved?: unknown[]
  warnings: string[]
}
