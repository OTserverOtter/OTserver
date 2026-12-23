import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  randomBytes,
  X509Certificate,
} from 'node:crypto'
import { isIP } from 'node:net'
import { APIError, type AuthStrategy, type PayloadRequest, type TypedUser } from 'payload'
import { getAuthorization, relationshipID } from '../access/authorization'

const credentialPrefix = 'Otter '

export const tokenDigest = (token: string) => createHash('sha256').update(token).digest('hex')

export const newToken = () => randomBytes(32).toString('base64url')

const pathOf = (req?: PayloadRequest) => {
  if (!req?.url) return ''
  try {
    return new URL(req.url, 'http://otserver.invalid').pathname
  } catch {
    return ''
  }
}

const acceptsScannerCredentials = (req?: PayloadRequest) => {
  const path = pathOf(req)
  return (
    path.startsWith('/api/otter/v1/') ||
    path === '/api/asset-imports' ||
    path.startsWith('/api/asset-imports/')
  )
}

export const otterMachineStrategy: AuthStrategy = {
  name: 'otter-machine',
  authenticate: async ({ headers, payload, req }) => {
    const authorization = headers.get('authorization')
    if (!req || !authorization?.startsWith(credentialPrefix) || !acceptsScannerCredentials(req))
      return { user: null }

    const token = authorization.slice(credentialPrefix.length)
    if (!/^[A-Za-z0-9_-]{40,}$/.test(token)) return { user: null }
    const now = new Date().toISOString()
    const result = await payload.find({
      collection: 'otter-scanners',
      depth: 0,
      limit: 1,
      overrideAccess: true,
      where: {
        and: [
          { credentialHash: { equals: tokenDigest(token) } },
          { enabled: { equals: true } },
          { credentialExpiresAt: { greater_than: now } },
        ],
      },
    })
    const scanner = result.docs[0]
    const siteID = relationshipID(scanner?.site)
    if (!scanner || !siteID) return { user: null }

    req.context.otterScannerID = String(scanner.id)
    req.context.otterScannerSiteID = String(siteID)

    return {
      user: {
        collection: 'users',
        email: `otter-${scanner.id}@otter.invalid`,
        id: `otter:${scanner.id}`,
        otterScannerID: String(scanner.id),
        role: null,
      } as unknown as TypedUser,
    }
  },
}

const encryptionKey = () => {
  const value = process.env.OTSERVER_OTTER_ENCRYPTION_KEY
  if (!value || !/^[\da-f]{64}$/i.test(value))
    throw new APIError('Otter credential encryption is not configured.', 503)
  return Buffer.from(value, 'hex')
}

export const encryptOtterCredentials = (value: unknown) => {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', encryptionKey(), iv)
  const encrypted = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()])
  return [
    'v1',
    iv.toString('base64url'),
    cipher.getAuthTag().toString('base64url'),
    encrypted.toString('base64url'),
  ].join('.')
}

export const decryptOtterCredentials = (value?: string | null) => {
  if (!value) return {}
  const [version, iv, tag, encrypted] = value.split('.')
  if (version !== 'v1' || !iv || !tag || !encrypted)
    throw new APIError('Stored Otter credentials have an unsupported format.', 500)
  const key = encryptionKey()
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'))
    decipher.setAuthTag(Buffer.from(tag, 'base64url'))
    return JSON.parse(
      Buffer.concat([
        decipher.update(Buffer.from(encrypted, 'base64url')),
        decipher.final(),
      ]).toString('utf8'),
    ) as Record<string, unknown>
  } catch {
    throw new APIError('Stored Otter credentials could not be decrypted.', 500)
  }
}

const configKeys = new Set([
  'targets',
  'interface',
  'sourceMac',
  'passiveEnabled',
  'passiveIdle',
  'reportMinutes',
  'noProtocols',
  'noArp',
  'noProfinet',
  'disablePnEpm',
  'allowDcpSource',
  'noS7',
  'noEnip',
  'noIoLink',
  'noBacnet',
  'noFins',
  'noFox',
  'noDnp3',
  'noDpws',
  'noIec61850',
  'noNetbios',
  'noSmb',
  'noRpc',
  'noHttp',
  'noAds',
  'noOpcua',
  'noSnmp',
  'noLldp',
  'noCdp',
  'noModbusTcp',
  'noMelsec',
  'melsec',
  'melsecEndpoints',
  'selfReport',
  'selfReportConfig',
  'microOtter',
  'microOtterPort',
  'microOtterAuthMode',
  'microOtterTargets',
  'microOtterTimeoutSeconds',
  'microOtterCaPem',
  'microOtterPinnedFingerprints',
  'adsSourceNetId',
  'adsTargetNetIds',
  'adsPorts',
  'opcuaPorts',
])

const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}(?:\/(?:[0-9]|[12][0-9]|3[0-2]))?$/
const isIPv4Address = (value: string) =>
  value.split('.').length === 4 &&
  value.split('.').every((part) => /^\d{1,3}$/.test(part) && Number(part) <= 255)
const ipv4Number = (address: string) =>
  address.split('.').reduce((value, part) => (value << 8n) | BigInt(part), 0n)
const targetContainsIPv4 = (target: string, address: string) => {
  const [network, prefixText] = target.split('/')
  const prefix = Number(prefixText || 32)
  const mask = prefix === 0 ? 0n : (0xffff_ffffn << BigInt(32 - prefix)) & 0xffff_ffffn
  const networkAddress = ipv4Number(network) & mask
  const candidate = ipv4Number(address)
  const count = 1n << BigInt(32 - prefix)
  if ((candidate & mask) !== networkAddress) return false
  return prefix >= 31 || (candidate !== networkAddress && candidate !== networkAddress + count - 1n)
}
const validMelsecAddress = (address: string) =>
  isIPv4Address(address) &&
  address.split('.').every((part) => String(Number(part)) === part) &&
  address !== '0.0.0.0' &&
  address !== '255.255.255.255' &&
  Number(address.split('.')[0]) < 224
const isDirectedBroadcast = (address: string, target: string) => {
  const [network, prefixText] = target.split('/')
  const prefix = Number(prefixText)
  if (!target.includes('/') || prefix >= 31) return false
  const mask = (0xffff_ffffn << BigInt(32 - prefix)) & 0xffff_ffffn
  const networkAddress = ipv4Number(network) & mask
  return ipv4Number(address) === networkAddress + (1n << BigInt(32 - prefix)) - 1n
}
const validMelsecEndpoints = (value: unknown, targets: unknown[]): value is string[] => {
  if (!Array.isArray(value) || value.length > 32) return false
  const addresses = new Set<string>()
  for (const endpoint of value) {
    if (typeof endpoint !== 'string' || endpoint.length > 32) return false
    const match = /^(?:tcp|udp):\/\/((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})$/.exec(endpoint)
    if (!match || match[0].length !== endpoint.length || !validMelsecAddress(match[1])) return false
    const port = Number(match[2])
    if (port < 1 || port > 65535 || addresses.has(match[1])) return false
    if (
      targets.some((target) => typeof target === 'string' && isDirectedBroadcast(match[1], target))
    )
      return false
    if (
      !targets.some((target) => {
        if (typeof target !== 'string') return false
        if (!target.includes('/')) return target === match[1]
        return targetContainsIPv4(target, match[1])
      })
    )
      return false
    addresses.add(match[1])
  }
  return true
}
const microOtterAuthModes = new Set(['none', 'password', 'mtls_pq'])
const microOtterProfileAuthModes = new Set(['auto', 'none', 'password', 'mtls_pq'])
const sha256Fingerprint = /^(?:[0-9a-fA-F]{64}|(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2})$/
const certificateBlock =
  /-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END CERTIFICATE-----(?=\r?\n|$)/y
const privateKeyBlock =
  /^-----BEGIN PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END PRIVATE KEY-----$/
// id-ml-dsa-65 (2.16.840.1.101.3.4.3.18), required by the scanner for both OIDs.
const mlDsa65Oid = Buffer.from('608648016503040312', 'hex')

const derElement = (der: Buffer, offset: number, tag: number) => {
  let content = offset + 2
  if (content > der.length || der[offset] !== tag) throw new Error('Invalid DER element')
  let length = der[offset + 1]
  if (length >= 0x80) {
    const bytes = length & 0x7f
    if (!bytes || bytes > 3 || content + bytes > der.length || der[content] === 0)
      throw new Error('Invalid DER length')
    length = der.readUIntBE(content, bytes)
    if (length < 0x80) throw new Error('Invalid DER length')
    content += bytes
  }
  const end = content + length
  if (end > der.length) throw new Error('Truncated DER element')
  return { content, end }
}

const hasMlDsa65Algorithm = (der: Buffer, offset: number) => {
  const algorithm = derElement(der, offset, 0x30)
  const oid = derElement(der, algorithm.content, 0x06)
  return oid.end <= algorithm.end && der.subarray(oid.content, oid.end).equals(mlDsa65Oid)
}

const decodePemBody = (body: string) => {
  const base64 = body.replace(/[\r\n]/g, '')
  const der = Buffer.from(base64, 'base64')
  if (der.toString('base64') !== base64) throw new Error('Invalid PEM encoding')
  return der
}

const pemCertificates = (value: string) => {
  const certificates: X509Certificate[] = []
  const now = Date.now()
  let rest = value.trim()
  while (rest) {
    certificateBlock.lastIndex = 0
    const block = certificateBlock.exec(rest)
    if (!block) throw new Error('Expected only PEM certificates')
    const der = decodePemBody(block[1])
    const certificate = new X509Certificate(der)
    if (!certificate.raw.equals(der)) throw new Error('Invalid certificate encoding')
    const sequence = derElement(der, 0, 0x30)
    const tbs = derElement(der, sequence.content, 0x30)
    const spki = certificate.publicKey.export({ format: 'der', type: 'spki' })
    if (
      !hasMlDsa65Algorithm(der, tbs.end) ||
      !hasMlDsa65Algorithm(spki, derElement(spki, 0, 0x30).content) ||
      !(certificate.validFromDate.getTime() <= now && now <= certificate.validToDate.getTime())
    )
      throw new Error('Expected a currently valid ML-DSA-65 certificate')
    certificates.push(certificate)
    rest = rest.slice(block[0].length).trimStart()
  }
  return certificates
}

export const validateCaPem = (value: unknown, label: string) => {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > 65_536)
    throw new APIError(`${label} must be text of at most 65,536 bytes.`, 400)
  try {
    pemCertificates(value)
  } catch {
    throw new APIError(
      `${label} must contain only valid PEM certificate blocks using ML-DSA-65 and within their validity dates.`,
      400,
    )
  }
}

const validateMicroOtterKeyPair = (certPem: string, keyPem: string) => {
  try {
    const [leaf] = pemCertificates(certPem)
    const block = privateKeyBlock.exec(keyPem.trim())
    if (!leaf || !block) throw new Error('Invalid client certificate or key PEM')
    const der = decodePemBody(block[1])
    if (derElement(der, 0, 0x30).end !== der.length) throw new Error('Trailing private key data')
    const key = createPrivateKey({ key: der, type: 'pkcs8', format: 'der' })
    if (leaf.checkPrivateKey(key)) return
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ERR_OSSL_EVP_UNSUPPORTED')
      throw new APIError(
        'This server’s Node.js/OpenSSL runtime cannot load the Micro-Otter ML-DSA-65 certificate or private key.',
        400,
      )
  }
  throw new APIError(
    'Micro-Otter requires an ML-DSA-65 client certificate and matching unencrypted PKCS#8 private key. All certificates in the chain must use ML-DSA-65 and be within their validity dates.',
    400,
  )
}
const validateIPv4TargetList = (targets: unknown, label: string, allowEmpty = false) => {
  if (!Array.isArray(targets) || (!allowEmpty && !targets.length) || targets.length > 1024)
    throw new APIError(
      `Enter ${allowEmpty ? 'valid' : 'one or more valid'} IPv4 addresses or CIDR ranges for ${label}.`,
      400,
    )
  let targetCount = 0
  for (const target of targets) {
    if (
      typeof target !== 'string' ||
      target.length > 64 ||
      !ipv4.test(target) ||
      target
        .split('/')[0]
        .split('.')
        .some((part) => Number(part) > 255)
    )
      throw new APIError('Enter one or more valid IPv4 addresses or CIDR ranges.', 400)
    const prefix = Number(target.split('/')[1] || 32)
    targetCount += 2 ** (32 - prefix)
    if (targetCount > 65_536)
      throw new APIError('The configured targets exceed Otter’s 65,536-address scan limit.', 400)
  }
}
const isAdsNetId = (value: unknown): value is string => {
  if (typeof value !== 'string') return false
  const octets = value.split('.')
  return (
    octets.length === 6 &&
    octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255) &&
    octets.some((octet) => Number(octet) > 0)
  )
}

const selfReportSectionKeys = [
  'identity',
  'hardware',
  'os',
  'network',
  'software',
  'security',
] as const

const isValidDotPath = (value: unknown): value is string => {
  if (typeof value !== 'string' || !value || value.length > 256) return false
  return value.split('.').every((segment) => segment.length > 0 && segment.trim() === segment)
}

const isValidCidr = (value: unknown): value is string => {
  if (typeof value !== 'string' || value.length > 64) return false
  const parts = value.split('/')
  if (parts.length !== 2) return false
  const [ip, prefixStr] = parts
  const family = isIP(ip)
  if (!family || !/^\d{1,3}$/.test(prefixStr)) return false
  const prefix = Number(prefixStr)
  return family === 4 ? prefix >= 0 && prefix <= 32 : prefix >= 0 && prefix <= 128
}

const validateSelfReportSections = (sections: unknown, label: string) => {
  if (!sections || typeof sections !== 'object' || Array.isArray(sections))
    throw new APIError(`${label} sections must be an object.`, 400)
  const record = sections as Record<string, unknown>
  const allowed = new Set<string>(selfReportSectionKeys)
  for (const [key, value] of Object.entries(record)) {
    if (!allowed.has(key)) throw new APIError(`Unsupported ${label} section: ${key}.`, 400)
    if (typeof value !== 'boolean')
      throw new APIError(`${label} section ${key} must be a boolean.`, 400)
  }
}

const validateExcludeFields = (fields: unknown, label: string) => {
  if (!Array.isArray(fields) || fields.length > 128)
    throw new APIError(`${label} exclude fields must be a list of at most 128 dot-paths.`, 400)
  if (fields.some((entry) => !isValidDotPath(entry)))
    throw new APIError(
      `${label} exclude fields must be non-empty dot-delimited field paths without whitespace.`,
      400,
    )
}

export const validateSelfReportConfig = (input: unknown) => {
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new APIError('Self-report configuration must be an object.', 400)
  const record = input as Record<string, unknown>
  const allowed = new Set(['sections', 'excludeFields'])
  const unknown = Object.keys(record).find((key) => !allowed.has(key))
  if (unknown) throw new APIError(`Unsupported self-report configuration option: ${unknown}.`, 400)
  if (record.sections !== undefined) validateSelfReportSections(record.sections, 'Self-report')
  if (record.excludeFields !== undefined) validateExcludeFields(record.excludeFields, 'Self-report')
}

export const hasCustomSelfReportConfig = (input: unknown) => {
  const config = input as { sections?: Record<string, boolean>; excludeFields?: string[] } | null
  return (
    Object.values(config?.sections ?? {}).some((enabled) => enabled === false) ||
    Boolean(config?.excludeFields?.length)
  )
}

export const requireCustomSelfReportCapability = (
  config: Record<string, unknown>,
  capabilities: unknown,
) => {
  if (
    config.selfReport === true &&
    hasCustomSelfReportConfig(config.selfReportConfig) &&
    (!Array.isArray(capabilities) || !capabilities.includes('self-report-config-v1'))
  )
    throw new APIError(
      'Custom self-report sections or exclusions require an Otter scanner that supports self-report-config-v1.',
      400,
    )
}

export const validateInternalMicroOtterConfig = (input: unknown) => {
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new APIError('Internal Micro-Otter configuration must be an object.', 400)
  const record = input as Record<string, unknown>
  const allowed = new Set([
    'enabled',
    'port',
    'listenAddresses',
    'allowedNetworks',
    'authMode',
    'username',
    'clientCaPem',
    'sections',
    'excludeFields',
  ])
  const unknown = Object.keys(record).find((key) => !allowed.has(key))
  if (unknown)
    throw new APIError(`Unsupported internal Micro-Otter configuration option: ${unknown}.`, 400)
  if (record.enabled !== undefined && typeof record.enabled !== 'boolean')
    throw new APIError('Internal Micro-Otter enabled must be a boolean.', 400)
  if (
    record.port !== undefined &&
    (!Number.isInteger(record.port) ||
      (record.port as number) < 1 ||
      (record.port as number) > 65535)
  )
    throw new APIError('Internal Micro-Otter port must be an integer from 1 to 65535.', 400)
  if (record.listenAddresses !== undefined) {
    if (
      !Array.isArray(record.listenAddresses) ||
      record.listenAddresses.length === 0 ||
      record.listenAddresses.length > 16 ||
      record.listenAddresses.some((addr) => typeof addr !== 'string' || isIP(addr) === 0)
    )
      throw new APIError(
        'Internal Micro-Otter listen addresses must contain 1 to 16 valid IPv4 or IPv6 addresses.',
        400,
      )
  }
  if (record.allowedNetworks !== undefined) {
    if (
      !Array.isArray(record.allowedNetworks) ||
      record.allowedNetworks.length === 0 ||
      record.allowedNetworks.length > 64 ||
      record.allowedNetworks.some((cidr) => !isValidCidr(cidr))
    )
      throw new APIError(
        'Internal Micro-Otter allowed networks must contain 1 to 64 valid CIDR ranges.',
        400,
      )
  }
  if (
    record.authMode !== undefined &&
    (typeof record.authMode !== 'string' || !microOtterAuthModes.has(record.authMode))
  )
    throw new APIError(
      'Internal Micro-Otter authentication mode must be none, password, or mtls_pq.',
      400,
    )
  if (
    record.username !== undefined &&
    (typeof record.username !== 'string' || !record.username.trim() || record.username.length > 128)
  )
    throw new APIError(
      'Internal Micro-Otter username must be non-empty text of at most 128 characters.',
      400,
    )
  if (record.clientCaPem !== undefined && record.clientCaPem !== null)
    validateCaPem(record.clientCaPem, 'Internal Micro-Otter client CA PEM')
  if (record.enabled === true && record.authMode === 'mtls_pq') {
    if (typeof record.clientCaPem !== 'string' || !record.clientCaPem.trim())
      throw new APIError(
        'Internal Micro-Otter Mutual PQ-TLS mode requires a client CA certificate (PEM).',
        400,
      )
  }
  if (record.sections !== undefined)
    validateSelfReportSections(record.sections, 'Internal Micro-Otter')
  if (record.excludeFields !== undefined)
    validateExcludeFields(record.excludeFields, 'Internal Micro-Otter')
  return structuredClone(record)
}

export const validateOtterConfiguration = (input: unknown) => {
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new APIError('Otter configuration must be an object.', 400)
  const config = input as Record<string, unknown>
  const unknown = Object.keys(config).find((key) => !configKeys.has(key))
  if (unknown) throw new APIError(`Unsupported Otter configuration option: ${unknown}.`, 400)

  if (!Array.isArray(config.targets) || !config.targets.length || config.targets.length > 1024)
    throw new APIError('Enter one or more valid IPv4 addresses or CIDR ranges.', 400)
  let targetCount = 0
  for (const target of config.targets) {
    if (
      typeof target !== 'string' ||
      target.length > 64 ||
      !ipv4.test(target) ||
      target
        .split('/')[0]
        .split('.')
        .some((part) => Number(part) > 255)
    )
      throw new APIError('Enter one or more valid IPv4 addresses or CIDR ranges.', 400)
    const prefix = Number(target.split('/')[1] || 32)
    targetCount += 2 ** (32 - prefix)
    if (targetCount > 65_536)
      throw new APIError('The configured targets exceed Otter’s 65,536-address scan limit.', 400)
  }

  if (
    config.interface !== undefined &&
    (typeof config.interface !== 'string' ||
      !config.interface.trim() ||
      config.interface.length > 256)
  )
    throw new APIError('The interface must be a non-empty name of at most 256 characters.', 400)
  if (
    config.sourceMac !== undefined &&
    (typeof config.sourceMac !== 'string' ||
      !/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(config.sourceMac))
  )
    throw new APIError('The source MAC address is invalid.', 400)
  if (
    config.melsecEndpoints !== undefined &&
    !validMelsecEndpoints(config.melsecEndpoints, config.targets)
  )
    throw new APIError(
      'MELSEC endpoints must be up to 32 unique configured-target IPv4 addresses using tcp://IPv4:PORT or udp://IPv4:PORT.',
      400,
    )

  for (const key of [
    'passiveEnabled',
    'passiveIdle',
    'selfReport',
    'microOtter',
    'melsec',
  ] as const) {
    if (config[key] !== undefined && typeof config[key] !== 'boolean')
      throw new APIError(`${key} must be a boolean.`, 400)
  }
  if (config.selfReportConfig !== undefined) validateSelfReportConfig(config.selfReportConfig)
  if (
    config.microOtterPort !== undefined &&
    (!Number.isInteger(config.microOtterPort) ||
      (config.microOtterPort as number) < 1 ||
      (config.microOtterPort as number) > 65535)
  )
    throw new APIError('Micro-Otter port must be an integer from 1 to 65535.', 400)
  if (
    config.microOtterAuthMode !== undefined &&
    (typeof config.microOtterAuthMode !== 'string' ||
      !microOtterProfileAuthModes.has(config.microOtterAuthMode))
  )
    throw new APIError(
      'Micro-Otter authentication mode must be auto, none, password, or mtls_pq.',
      400,
    )
  if (config.microOtterTargets !== undefined)
    validateIPv4TargetList(config.microOtterTargets, 'Micro-Otter targets', true)
  if (
    config.microOtterTimeoutSeconds !== undefined &&
    (!Number.isInteger(config.microOtterTimeoutSeconds) ||
      (config.microOtterTimeoutSeconds as number) < 1 ||
      (config.microOtterTimeoutSeconds as number) > 120)
  )
    throw new APIError('Micro-Otter timeout must be an integer from 1 to 120 seconds.', 400)
  if (config.microOtterCaPem !== undefined)
    validateCaPem(config.microOtterCaPem, 'Micro-Otter CA PEM')
  if (config.microOtterPinnedFingerprints !== undefined) {
    if (
      !config.microOtterPinnedFingerprints ||
      typeof config.microOtterPinnedFingerprints !== 'object' ||
      Array.isArray(config.microOtterPinnedFingerprints) ||
      Object.keys(config.microOtterPinnedFingerprints).length > 1024 ||
      Object.entries(config.microOtterPinnedFingerprints).some(
        ([target, fingerprint]) =>
          (target !== '*' && !isIPv4Address(target)) ||
          typeof fingerprint !== 'string' ||
          !sha256Fingerprint.test(fingerprint.trim()),
      )
    )
      throw new APIError(
        'Micro-Otter pinned fingerprints must map IPv4 addresses or "*" to 64-hex SHA-256 fingerprints.',
        400,
      )
  }
  if (
    config.reportMinutes !== undefined &&
    (!Number.isInteger(config.reportMinutes) ||
      (config.reportMinutes as number) < 1 ||
      (config.reportMinutes as number) > 1440)
  )
    throw new APIError(
      'The report interval must be a whole number of minutes from 1 to 1,440.',
      400,
    )

  for (const [key, value] of Object.entries(config)) {
    if (key.startsWith('no') || key === 'disablePnEpm' || key === 'allowDcpSource') {
      if (typeof value !== 'boolean') throw new APIError(`${key} must be a boolean.`, 400)
    }
  }
  if (
    config.opcuaPorts !== undefined &&
    (!Array.isArray(config.opcuaPorts) ||
      config.opcuaPorts.length > 64 ||
      config.opcuaPorts.some(
        (port) => !Number.isInteger(port) || Number(port) < 1 || Number(port) > 65535,
      ))
  )
    throw new APIError('OPC UA ports must be integers from 1 to 65535.', 400)

  if (config.adsSourceNetId !== undefined && !isAdsNetId(config.adsSourceNetId))
    throw new APIError('ADS source NetID must contain six decimal octets from 0 to 255.', 400)
  if (
    config.adsTargetNetIds !== undefined &&
    (!config.adsTargetNetIds ||
      typeof config.adsTargetNetIds !== 'object' ||
      Array.isArray(config.adsTargetNetIds) ||
      Object.keys(config.adsTargetNetIds).length > 1024 ||
      Object.entries(config.adsTargetNetIds).some(
        ([target, netID]) => !isIPv4Address(target) || !isAdsNetId(netID),
      ))
  )
    throw new APIError('ADS target NetIDs must map IPv4 addresses to valid AMS NetIDs.', 400)
  if (
    config.adsPorts !== undefined &&
    (!Array.isArray(config.adsPorts) ||
      config.adsPorts.length > 8 ||
      config.adsPorts.some(
        (port) => !Number.isInteger(port) || Number(port) < 1 || Number(port) > 65535,
      ) ||
      new Set(config.adsPorts).size !== config.adsPorts.length)
  )
    throw new APIError('ADS AMS ports must be unique integers from 1 to 65535 (at most 8).', 400)

  return structuredClone(config)
}

export const validateOtterCredentials = (input: unknown) => {
  if (!input || typeof input !== 'object' || Array.isArray(input))
    throw new APIError('Otter credentials must be an object.', 400)
  const value = input as Record<string, unknown>
  const allowed = new Set([
    'snmp',
    'opcuaCredentials',
    'opcuaUsername',
    'opcuaPassword',
    'microOtterCredentials',
  ])
  const unknown = Object.keys(value).find((key) => !allowed.has(key))
  if (unknown) throw new APIError(`Unsupported credential option: ${unknown}.`, 400)
  if (value.snmp !== undefined) {
    const entries = Array.isArray(value.snmp) ? value.snmp : [value.snmp]
    if (
      entries.length > 32 ||
      entries.some((item) => {
        if (!item || typeof item !== 'object' || Array.isArray(item)) return true
        const credential = item as Record<string, unknown>
        const keys = new Set([
          'version',
          'community',
          'username',
          'contextName',
          'authProtocol',
          'authPassword',
          'privacyProtocol',
          'privacyPassword',
        ])
        if (Object.keys(credential).some((key) => !keys.has(key))) return true
        for (const [key, field] of Object.entries(credential)) {
          if (
            typeof field !== 'string' ||
            field.length > (key.toLowerCase().includes('password') ? 4096 : 512)
          )
            return true
        }
        if (
          credential.authProtocol !== undefined &&
          !['md5', 'sha1', 'sha224', 'sha256', 'sha384', 'sha512'].includes(
            String(credential.authProtocol).toLowerCase(),
          )
        )
          return true
        if (
          credential.privacyProtocol !== undefined &&
          !['des', 'aes128', 'aes192', 'aes256'].includes(
            String(credential.privacyProtocol).toLowerCase(),
          )
        )
          return true
        if (
          (credential.authProtocol !== undefined &&
            (typeof credential.authPassword !== 'string' || credential.authPassword.length < 8)) ||
          (credential.privacyProtocol !== undefined &&
            (typeof credential.privacyPassword !== 'string' ||
              credential.privacyPassword.length < 8))
        )
          return true
        return Boolean(
          credential.version !== undefined &&
          !['1', '2c', '3', 'auto'].includes(String(credential.version).toLowerCase()),
        )
      })
    )
      throw new APIError('SNMP credentials contain invalid entries.', 400)
  }
  const opcua = value.opcuaCredentials
  if (
    opcua !== undefined &&
    (Array.isArray(opcua)
      ? opcua.length > 32 || opcua.some((entry) => !isOpcuaCredential(entry))
      : !isOpcuaCredential(opcua))
  )
    throw new APIError('OPC UA credentials contain invalid entries.', 400)
  for (const key of ['opcuaUsername', 'opcuaPassword'])
    if (
      value[key] !== undefined &&
      (typeof value[key] !== 'string' || value[key].length > (key === 'opcuaPassword' ? 4096 : 512))
    )
      throw new APIError(`${key} must be text.`, 400)
  const microOtter = value.microOtterCredentials
  if (
    microOtter !== undefined &&
    (Array.isArray(microOtter)
      ? microOtter.length > 8 || microOtter.some((entry) => !isMicroOtterCredential(entry))
      : !isMicroOtterCredential(microOtter))
  )
    throw new APIError('Micro-Otter credentials contain invalid entries.', 400)
  return structuredClone(value)
}

const isMicroOtterCredential = (value: unknown) => {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const entry = value as Record<string, unknown>
  const keys = new Set(['authMode', 'username', 'password', 'clientCertPem', 'clientKeyPem'])
  if (Object.keys(entry).some((key) => !keys.has(key))) return false
  if (
    entry.authMode !== undefined &&
    (typeof entry.authMode !== 'string' || !microOtterAuthModes.has(entry.authMode))
  )
    return false
  if (
    entry.username !== undefined &&
    (typeof entry.username !== 'string' ||
      entry.username.length > 512 ||
      entry.username.includes(':'))
  )
    return false
  if (
    entry.password !== undefined &&
    (typeof entry.password !== 'string' || entry.password.length > 4096)
  )
    return false
  if (
    entry.clientCertPem !== undefined &&
    (typeof entry.clientCertPem !== 'string' ||
      Buffer.byteLength(entry.clientCertPem, 'utf8') > 65_536)
  )
    return false
  if (
    entry.clientKeyPem !== undefined &&
    (typeof entry.clientKeyPem !== 'string' ||
      Buffer.byteLength(entry.clientKeyPem, 'utf8') > 65_536)
  )
    return false
  const hasPassword = typeof entry.password === 'string' && entry.password.length > 0
  const hasCert = typeof entry.clientCertPem === 'string' && entry.clientCertPem.trim().length > 0
  const hasKey = typeof entry.clientKeyPem === 'string' && entry.clientKeyPem.trim().length > 0
  if (hasCert !== hasKey) return false
  if (entry.authMode === 'password' && !hasPassword) return false
  if (entry.authMode === 'mtls_pq' && (!hasCert || !hasKey)) return false
  if (!hasPassword && !hasCert && entry.authMode !== 'none') return false
  if (hasCert)
    validateMicroOtterKeyPair(entry.clientCertPem as string, entry.clientKeyPem as string)
  return true
}

const isOpcuaCredential = (value: unknown) =>
  Boolean(
    value &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).every((key) => ['username', 'password'].includes(key)) &&
    typeof (value as Record<string, unknown>).username === 'string' &&
    (value as Record<string, string>).username.length <= 512 &&
    ((value as Record<string, unknown>).password === undefined ||
      (typeof (value as Record<string, unknown>).password === 'string' &&
        (value as Record<string, string>).password.length <= 4096)),
  )

export const scannerIDFromRequest = (req: PayloadRequest) => {
  const value = req.context.otterScannerID
  return typeof value === 'string' ? value : undefined
}

export const requireOtterScanner = (req: PayloadRequest) => {
  const id = scannerIDFromRequest(req)
  if (!id) throw new APIError('Otter scanner authentication is required.', 401)
  return id
}

export const requireOtterConfigAccess = async (
  req: PayloadRequest,
  site: unknown,
  write = false,
) => {
  const authorization = await getAuthorization(req)
  const siteID = String(relationshipID(site) ?? '')
  if (
    !authorization.canConfigureOtter ||
    !(
      authorization.isAdmin ||
      (write
        ? authorization.writableSiteIDs.includes(siteID)
        : authorization.readableSiteIDs.includes(siteID))
    )
  )
    throw new APIError('Otter Config permission for this site is required.', 403)
}
