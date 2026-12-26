import { APIError, type Endpoint, type Payload, type PayloadRequest } from 'payload'
import { isIP } from 'node:net'
import { createHash, randomUUID } from 'node:crypto'
import { open } from 'node:fs/promises'
import path from 'node:path'
import { Readable } from 'node:stream'
import { getAuthorization, relationshipID } from '../access/authorization'
import { inTransaction } from '../integrations/payload/transactions'
import { safeFailure } from '../jobs/errors'
import { compareOtterVersions, MAX_OTTER_RELEASE_SIZE, OTTER_UPDATE_TARGETS } from './releases'
import type {
  OtterRelease,
  OtterRun,
  OtterScanner,
  OtterSchedule,
  OtterUpdate,
} from '../payload-types'
import {
  decryptOtterCredentials,
  encryptOtterCredentials,
  hasCustomSelfReportConfig,
  newToken,
  requireCustomSelfReportCapability,
  requireOtterConfigAccess,
  requireOtterScanner,
  scannerIDFromRequest,
  tokenDigest,
  validateCaPem,
  validateOtterCredentials,
  validateOtterConfiguration,
} from './security'
import { dueOccurrence } from './scheduling'
import { getAssetOverrides } from '../application/processImport'
import {
  configuredControllerURL,
  isLoopbackControllerURL,
  validateControllerURL,
} from '../application/settings'
import { systemRequest } from '../integrations/payload/requests'
import {
  assertSiteAllowsImports,
  IMPORTS_BLOCKED_MESSAGE,
  importableSitesWhere,
  siteBlocksImports,
} from '../application/importSites'
import {
  activeRunStatuses,
  assertCurrentOtterRunLease,
  assertOtterRunOwner,
  isRunLeaseExpired,
  OTTER_RUN_LEASE_MS,
} from './runLease'
import { MAX_PASSIVE_STATUS_BYTES, receivePassiveStatus, withPollSitePolicy } from './passive'

const json = (data: unknown, status = 200) =>
  Response.json(data, { headers: { 'Cache-Control': 'no-store' }, status })

const passiveStatuses = [
  'disabled',
  'listening',
  'partial',
  'captureUnavailable',
  'adapterUnavailable',
  'policyRejected',
] as const

const internalMicroOtterStatuses = ['disabled', 'running', 'error'] as const
const microOtterClientCertReportStatuses = ['uninitialized', 'ready', 'error'] as const
const INTERNAL_MICRO_OTTER_LEASE_MS = 60 * 60_000

const scannerReport = (input: Record<string, unknown>) => {
  if (
    input.version !== undefined &&
    (typeof input.version !== 'string' || input.version.length > 64)
  )
    throw new APIError('Scanner version is invalid.', 400)
  if (
    input.buildTarget !== undefined &&
    (typeof input.buildTarget !== 'string' ||
      !OTTER_UPDATE_TARGETS.includes(input.buildTarget as (typeof OTTER_UPDATE_TARGETS)[number]))
  )
    throw new APIError('Scanner build target is invalid.', 400)
  if (
    input.osVersion !== undefined &&
    (typeof input.osVersion !== 'string' ||
      !input.osVersion.trim() ||
      input.osVersion.length > 256 ||
      /[\u0000-\u001f]/.test(input.osVersion))
  )
    throw new APIError('Scanner OS version is invalid.', 400)
  if (
    input.binaryDigest !== undefined &&
    (typeof input.binaryDigest !== 'string' || !/^[a-f\d]{64}$/i.test(input.binaryDigest))
  )
    throw new APIError('Scanner executable digest is invalid.', 400)
  for (const key of ['capabilities', 'interfaces']) {
    const value = input[key]
    if (
      value !== undefined &&
      (!Array.isArray(value) ||
        value.length > 128 ||
        value.some((entry) => typeof entry !== 'string' || entry.length > 256))
    )
      throw new APIError(`Scanner ${key} must be a bounded list of text values.`, 400)
  }
  if (
    input.passiveDropped !== undefined &&
    (!Number.isSafeInteger(input.passiveDropped) || Number(input.passiveDropped) < 0)
  )
    throw new APIError('Scanner passive drop count is invalid.', 400)
  if (
    input.passiveStatus !== undefined &&
    (typeof input.passiveStatus !== 'string' ||
      !passiveStatuses.includes(input.passiveStatus as (typeof passiveStatuses)[number]))
  )
    throw new APIError('Scanner passive status is invalid.', 400)
  if (
    input.computerName !== undefined &&
    (typeof input.computerName !== 'string' ||
      !input.computerName.trim() ||
      input.computerName.length > 256 ||
      /[\u0000-\u001f]/.test(input.computerName))
  )
    throw new APIError('Scanner computer name is invalid.', 400)

  let networkAdapters:
    | Array<{
        name: string
        friendlyName: string
        description: string
        macAddress?: string
        ipAddresses: string[]
      }>
    | undefined
  if (input.networkAdapters !== undefined) {
    if (!Array.isArray(input.networkAdapters) || input.networkAdapters.length > 32)
      throw new APIError('Scanner network adapters must be a bounded list.', 400)
    networkAdapters = input.networkAdapters.map((value) => {
      if (!value || typeof value !== 'object' || Array.isArray(value))
        throw new APIError('Scanner network adapter is invalid.', 400)
      const adapter = value as Record<string, unknown>
      if (
        Object.keys(adapter).some(
          (key) =>
            !['name', 'friendlyName', 'description', 'macAddress', 'ipAddresses'].includes(key),
        ) ||
        ['name', 'friendlyName', 'description'].some(
          (key) =>
            typeof adapter[key] !== 'string' ||
            !String(adapter[key]).trim() ||
            String(adapter[key]).length > 256 ||
            /[\u0000-\u001f]/.test(String(adapter[key])),
        ) ||
        (adapter.macAddress !== undefined &&
          (typeof adapter.macAddress !== 'string' ||
            !/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(adapter.macAddress))) ||
        !Array.isArray(adapter.ipAddresses) ||
        adapter.ipAddresses.length > 16 ||
        adapter.ipAddresses.some(
          (address) => typeof address !== 'string' || isIP(address) === 0 || address.length > 64,
        )
      )
        throw new APIError('Scanner network adapter is invalid.', 400)
      return {
        name: adapter.name as string,
        friendlyName: adapter.friendlyName as string,
        description: adapter.description as string,
        ...(typeof adapter.macAddress === 'string'
          ? { macAddress: adapter.macAddress.toUpperCase() }
          : {}),
        ipAddresses: [...new Set(adapter.ipAddresses as string[])],
      }
    })
  }
  return {
    ...(typeof input.version === 'string' ? { version: input.version } : {}),
    ...(typeof input.buildTarget === 'string' ? { buildTarget: input.buildTarget } : {}),
    ...(typeof input.osVersion === 'string' ? { osVersion: input.osVersion.trim() } : {}),
    ...(typeof input.binaryDigest === 'string'
      ? { binaryDigest: input.binaryDigest.toLowerCase() }
      : {}),
    ...(Array.isArray(input.capabilities) ? { capabilities: input.capabilities as string[] } : {}),
    ...(Array.isArray(input.interfaces) ? { interfaces: input.interfaces as string[] } : {}),
    ...(typeof input.passiveDropped === 'number' ? { passiveDropped: input.passiveDropped } : {}),
    ...(typeof input.passiveStatus === 'string'
      ? { passiveStatus: input.passiveStatus as (typeof passiveStatuses)[number] }
      : {}),
    ...(typeof input.computerName === 'string' ? { computerName: input.computerName.trim() } : {}),
    ...(networkAdapters ? { networkAdapters } : {}),
    ...parseInternalMicroOtterReport(input.internalMicroOtter),
    ...parseMicroOtterClientCertReport(input.microOtterClientCert),
  }
}

type MicroOtterClientCertReportUpdate = {
  microOtterClientCertStatus?: 'uninitialized' | 'ready' | 'error'
  microOtterClientCaPem?: string
  microOtterClientCertPem?: string
  microOtterClientCaFingerprint?: string
  microOtterClientCertFingerprint?: string
  microOtterClientCertExpiresAt?: string | null
  microOtterClientCertError?: string | null
  microOtterClientCertFulfilledRequestId?: string
}

const parseMicroOtterClientCertReport = (value: unknown): MicroOtterClientCertReportUpdate => {
  if (value === undefined) return {}
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new APIError('Scanner Micro-Otter client certificate status is invalid.', 400)
  const record = value as Record<string, unknown>
  if (
    typeof record.state !== 'string' ||
    !microOtterClientCertReportStatuses.includes(
      record.state as (typeof microOtterClientCertReportStatuses)[number],
    )
  )
    throw new APIError('Scanner Micro-Otter client certificate state is invalid.', 400)
  const requestId =
    typeof record.requestId === 'string' &&
    record.requestId.trim().length > 0 &&
    record.requestId.length <= 128 &&
    !/[\u0000-\u001f]/.test(record.requestId)
      ? record.requestId.trim()
      : record.requestId === undefined
        ? undefined
        : null
  if (requestId === null)
    throw new APIError('Scanner Micro-Otter client certificate request ID is invalid.', 400)
  const errorMessage =
    typeof record.error === 'string' &&
    record.error.length <= 512 &&
    !/[\u0000-\u001f]/.test(record.error)
      ? record.error.trim()
      : record.error === undefined
        ? undefined
        : null
  if (errorMessage === null)
    throw new APIError('Scanner Micro-Otter client certificate error message is invalid.', 400)
  if (record.state === 'ready') {
    validateCaPem(record.caCertPem, 'Scanner Micro-Otter client CA PEM')
    validateCaPem(record.clientCertPem, 'Scanner Micro-Otter client certificate PEM')
    const caFingerprint =
      typeof record.caFingerprint === 'string' &&
      /^[0-9a-fA-F]{64}$/.test(record.caFingerprint.trim())
        ? record.caFingerprint.trim().toLowerCase()
        : null
    const clientFingerprint =
      typeof record.clientFingerprint === 'string' &&
      /^[0-9a-fA-F]{64}$/.test(record.clientFingerprint.trim())
        ? record.clientFingerprint.trim().toLowerCase()
        : null
    if (!caFingerprint || !clientFingerprint)
      throw new APIError('Scanner Micro-Otter client certificate fingerprints are invalid.', 400)
    const expiresAt =
      typeof record.expiresAt === 'string' &&
      record.expiresAt.length <= 64 &&
      Number.isFinite(Date.parse(record.expiresAt))
        ? new Date(record.expiresAt).toISOString()
        : record.expiresAt === undefined
          ? null
          : false
    if (expiresAt === false)
      throw new APIError('Scanner Micro-Otter client certificate expiry is invalid.', 400)
    return {
      microOtterClientCertStatus: 'ready' as const,
      microOtterClientCaPem: String(record.caCertPem),
      microOtterClientCertPem: String(record.clientCertPem),
      microOtterClientCaFingerprint: caFingerprint,
      microOtterClientCertFingerprint: clientFingerprint,
      microOtterClientCertExpiresAt: expiresAt,
      microOtterClientCertError: null,
      ...(requestId ? { microOtterClientCertFulfilledRequestId: requestId } : {}),
    }
  }
  return {
    microOtterClientCertStatus: record.state as 'uninitialized' | 'error',
    microOtterClientCertError: errorMessage ?? null,
    ...(requestId ? { microOtterClientCertFulfilledRequestId: requestId } : {}),
  }
}

const parseInternalMicroOtterReport = (value: unknown) => {
  if (value === undefined) return {}
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new APIError('Scanner internal Micro-Otter status is invalid.', 400)
  const record = value as Record<string, unknown>
  if (
    typeof record.state !== 'string' ||
    !internalMicroOtterStatuses.includes(
      record.state as (typeof internalMicroOtterStatuses)[number],
    )
  )
    throw new APIError('Scanner internal Micro-Otter state is invalid.', 400)
  const fingerprint =
    typeof record.fingerprint === 'string' && /^[0-9a-fA-F]{64}$/.test(record.fingerprint.trim())
      ? record.fingerprint.trim().toLowerCase()
      : record.fingerprint === undefined
        ? undefined
        : null
  if (fingerprint === null)
    throw new APIError('Scanner internal Micro-Otter fingerprint is invalid.', 400)
  const errorMessage =
    typeof record.error === 'string' &&
    record.error.length <= 512 &&
    !/[\u0000-\u001f]/.test(record.error)
      ? record.error.trim()
      : record.error === undefined
        ? undefined
        : null
  if (errorMessage === null)
    throw new APIError('Scanner internal Micro-Otter error message is invalid.', 400)
  const { policyRevision, policyExpiresAt, policyStale } = record
  if (
    (policyRevision !== undefined &&
      (typeof policyRevision !== 'string' || !/^[0-9a-f]{64}$/.test(policyRevision))) ||
    (policyExpiresAt !== undefined &&
      (typeof policyExpiresAt !== 'string' ||
        policyExpiresAt.length > 32 ||
        !Number.isFinite(Date.parse(policyExpiresAt)))) ||
    (policyRevision === undefined) !== (policyExpiresAt === undefined) ||
    (policyStale !== undefined && typeof policyStale !== 'boolean')
  )
    throw new APIError('Scanner internal Micro-Otter policy status is invalid.', 400)
  return {
    internalMicroOtterStatus: record.state as (typeof internalMicroOtterStatuses)[number],
    internalMicroOtterFingerprint: fingerprint ?? null,
    internalMicroOtterError: errorMessage ?? null,
    internalMicroOtterPolicyRevision: (policyRevision as string | undefined) ?? null,
    internalMicroOtterPolicyExpiresAt: (policyExpiresAt as string | undefined) ?? null,
    internalMicroOtterPolicyStale: (policyStale as boolean | undefined) ?? null,
  }
}

const internalMicroOtterReportChanged = (
  scanner: OtterScanner,
  report: ReturnType<typeof parseInternalMicroOtterReport>,
) =>
  Object.entries(report).some(
    ([key, value]) =>
      key !== 'internalMicroOtterPolicyExpiresAt' && value !== scanner[key as keyof OtterScanner],
  )

const body = async (req: PayloadRequest, maxBytes = 32_000) => {
  const length = Number(req.headers.get('content-length') || 0)
  if (length > maxBytes) throw new APIError('Request body is too large.', 413)
  const stream = (req as Request).body
  if (!stream) throw new APIError('A JSON request body is required.', 400)
  const reader = stream.getReader()
  const chunks: Uint8Array[] = []
  let bytes = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    bytes += value.byteLength
    if (bytes > maxBytes) {
      await reader.cancel()
      throw new APIError('Request body is too large.', 413)
    }
    chunks.push(value)
  }
  const text = Buffer.concat(chunks).toString('utf8')
  try {
    const result: unknown = JSON.parse(text)
    if (!result || typeof result !== 'object' || Array.isArray(result)) throw new Error()
    return result as Record<string, unknown>
  } catch {
    throw new APIError('A JSON object is required.', 400)
  }
}

const isLoopbackURL = (url: URL) =>
  ['http:', 'https:'].includes(url.protocol) && isLoopbackControllerURL(url)

let invalidControllerURLReported = false

const humanOrigin = async (req: PayloadRequest) => {
  const origin = req.headers.get('origin')
  const configured = await configuredControllerURL(req.payload, req)
  if (!origin || !req.url) throw new APIError('A same-origin browser request is required.', 403)

  const allowedURLs: URL[] = []
  let hasConfiguredOrigin = false
  if (configured) {
    try {
      allowedURLs.push(new URL(configured))
      hasConfiguredOrigin = true
    } catch (error) {
      // A malformed public URL does not invalidate the request's actual same origin.
      if (!invalidControllerURLReported) {
        invalidControllerURLReported = true
        req.payload.logger.warn({
          event: 'otter.controller-url.invalid',
          error: safeFailure(error),
        })
      }
    }
  }

  const allowRequestOrigin = !hasConfiguredOrigin || process.env.NODE_ENV !== 'production'
  let requestURL: URL
  try {
    requestURL = new URL(req.url, 'http://otserver.invalid')
  } catch {
    throw new APIError('A same-origin browser request is required.', 403)
  }
  if (allowRequestOrigin || isLoopbackURL(requestURL)) allowedURLs.push(requestURL)

  const firstHeader = (name: string) => req.headers.get(name)?.split(',')[0]?.trim()
  const host = firstHeader('x-forwarded-host') || req.headers.get('host')
  const protocol = firstHeader('x-forwarded-proto') || requestURL.protocol.slice(0, -1)
  if (host && ['http', 'https'].includes(protocol)) {
    try {
      const forwardedURL = new URL(`${protocol}://${host}`)
      if (allowRequestOrigin || isLoopbackURL(forwardedURL)) allowedURLs.push(forwardedURL)
    } catch {
      // Ignore malformed proxy headers and fail closed below.
    }
  }

  try {
    const browserURL = new URL(origin)
    if (
      allowedURLs.some(
        (url) =>
          url.origin === browserURL.origin ||
          // Loopback aliases can differ from Next's internal host, including in standalone builds.
          (isLoopbackURL(url) &&
            isLoopbackURL(browserURL) &&
            url.protocol === browserURL.protocol &&
            url.port === browserURL.port),
      )
    )
      return
  } catch {
    // An invalid Origin is rejected with the same response as a foreign origin.
  }
  throw new APIError('Cross-origin Otter management requests are not allowed.', 403)
}

const requireHuman = async (req: PayloadRequest, site?: unknown, write = false) => {
  if (scannerIDFromRequest(req)) throw new APIError('This action requires a management user.', 403)
  if (!req.user) throw new APIError('Authentication is required.', 401)
  const auth = await getAuthorization(req)
  if (!auth.canConfigureOtter) throw new APIError('The Otter Config role is required.', 403)
  if (site !== undefined) await requireOtterConfigAccess(req, site, write)
  return auth
}

const scannerDocument = async (req: PayloadRequest): Promise<OtterScanner> => {
  const id = requireOtterScanner(req)
  const scanner = await req.payload.findByID({
    collection: 'otter-scanners',
    depth: 0,
    id,
    overrideAccess: true,
    req,
  })
  if (!scanner.enabled) throw new APIError('Otter scanner is disabled.', 403)
  return scanner
}

const profileFor = async (req: PayloadRequest, id: unknown, scannerID: string) => {
  if (typeof id !== 'string') throw new APIError('A scan profile is required.', 400)
  const profile = await req.payload.findByID({
    collection: 'otter-profiles',
    depth: 0,
    id,
    overrideAccess: true,
    req,
  })
  if (String(relationshipID(profile.scanner)) !== scannerID)
    throw new APIError('The profile does not belong to this scanner.', 403)
  const configuration = validateOtterConfiguration(profile.configuration)
  return { configuration, encryptedCredentials: profile.encryptedCredentials, profile }
}

const supportsOtterVersion = (version: string | null | undefined, minimum: string) => {
  try {
    return Boolean(version && compareOtterVersions(version, minimum) >= 0)
  } catch {
    return false
  }
}

const publicControllerURL = async (req: PayloadRequest, configuredValue?: string) => {
  const value = configuredValue ?? (await configuredControllerURL(req.payload, req))
  if (!value)
    throw new APIError('Configure the public controller URL before Otter jobs can run.', 503)
  const validation = validateControllerURL(value)
  if (validation !== true)
    throw new APIError(`The public controller URL is invalid. ${validation}`, 503)
  const url = new URL(value)
  return url.toString().replace(/\/$/, '')
}

const runInput = async (
  req: PayloadRequest,
  scanner: OtterScanner,
  profileID: unknown,
  schedule?: OtterSchedule,
  scheduledFor?: Date,
) => {
  const { configuration, encryptedCredentials, profile } = await profileFor(
    req,
    profileID,
    String(scanner.id),
  )
  const siteID = String(relationshipID(scanner.site))
  if (String(relationshipID(profile.site)) !== siteID)
    throw new APIError('The profile and scanner must belong to the same site.', 400)
  await assertSiteAllowsImports(siteID, req)
  const configSnapshot: Record<string, unknown> = { ...configuration, name: profile.name }
  if (configSnapshot.noCdp === true && !supportsOtterVersion(scanner.version, '0.17.0'))
    throw new APIError(
      'Disabling CDP requires an Otter scanner running version 0.17.0 or newer.',
      400,
    )
  if (configSnapshot.noCdp === false) delete configSnapshot.noCdp
  if (configSnapshot.noIoLink === true && !supportsOtterVersion(scanner.version, '0.18.0'))
    throw new APIError(
      'Disabling IO-Link device discovery requires an Otter scanner running version 0.18.0 or newer.',
      400,
    )
  if (configSnapshot.noIoLink === false) delete configSnapshot.noIoLink
  if (configSnapshot.noModbusTcp === true && !supportsOtterVersion(scanner.version, '0.20.0'))
    throw new APIError(
      'Disabling Modbus TCP requires an Otter scanner running version 0.20.0 or newer.',
      400,
    )
  if (configSnapshot.noModbusTcp === false) delete configSnapshot.noModbusTcp
  if (
    configSnapshot.noDpws === true &&
    (!Array.isArray(scanner.capabilities) || !scanner.capabilities.includes('dpws-v1'))
  )
    throw new APIError(
      'Disabling DPWS / WS-Discovery requires an Otter scanner that supports the dpws-v1 capability.',
      400,
    )
  if (configSnapshot.noDpws === false) delete configSnapshot.noDpws
  if (
    configSnapshot.noMdns === true &&
    (!Array.isArray(scanner.capabilities) || !scanner.capabilities.includes('mdns-v1'))
  )
    throw new APIError(
      'Disabling mDNS / DNS-SD requires an Otter scanner that supports the mdns-v1 capability.',
      400,
    )
  if (configSnapshot.noMdns === false) delete configSnapshot.noMdns
  const melsecEndpoints = Array.isArray(configSnapshot.melsecEndpoints)
    ? configSnapshot.melsecEndpoints
    : []
  const melsecDisabled = configSnapshot.noProtocols === true || configSnapshot.noMelsec === true
  delete configSnapshot.noMelsec
  delete configSnapshot.melsec
  if (melsecDisabled) {
    delete configSnapshot.melsecEndpoints
  } else if (
    Array.isArray(scanner.capabilities) &&
    scanner.capabilities.includes('melsec-sweep-v1')
  ) {
    configSnapshot.melsec = true
    if (melsecEndpoints.length === 0) delete configSnapshot.melsecEndpoints
  } else if (melsecEndpoints.length === 0) {
    delete configSnapshot.melsecEndpoints
  } else if (!Array.isArray(scanner.capabilities) || !scanner.capabilities.includes('melsec-v1')) {
    throw new APIError(
      'MELSEC endpoints require an Otter scanner that supports the melsec-v1 capability.',
      400,
    )
  }
  if (
    configSnapshot.selfReport === true &&
    (!Array.isArray(scanner.capabilities) ||
      (!scanner.capabilities.includes('self-report-v1') &&
        !scanner.capabilities.includes('self-report-v2')))
  )
    throw new APIError(
      'Host self-reporting requires an Otter scanner that supports the self-report-v1 or self-report-v2 capability.',
      400,
    )
  if (configSnapshot.selfReport === true) {
    requireCustomSelfReportCapability(configSnapshot, scanner.capabilities)
    const sr = configSnapshot.selfReportConfig
    if (sr && typeof sr === 'object' && !Array.isArray(sr)) {
      const record = sr as Record<string, unknown>
      const sections =
        record.sections && typeof record.sections === 'object' && !Array.isArray(record.sections)
          ? (record.sections as Record<string, unknown>)
          : undefined
      const excludeFields = Array.isArray(record.excludeFields)
        ? (record.excludeFields as string[])
        : []
      if (!hasCustomSelfReportConfig(sr)) {
        delete configSnapshot.selfReportConfig
      } else {
        configSnapshot.selfReportConfig = {
          sections: {
            identity: sections?.identity !== false,
            hardware: sections?.hardware !== false,
            os: sections?.os !== false,
            network: sections?.network !== false,
            software: sections?.software !== false,
            security: sections?.security !== false,
          },
          ...(excludeFields.length > 0 ? { excludeFields } : {}),
        }
      }
    }
  } else {
    delete configSnapshot.selfReport
    delete configSnapshot.selfReportConfig
  }

  let runEncryptedCredentials = encryptedCredentials || null
  if (configSnapshot.microOtter === true) {
    if (!Array.isArray(scanner.capabilities) || !scanner.capabilities.includes('micro-otter-v1'))
      throw new APIError(
        'Micro-Otter host inventory queries require an Otter scanner that supports the micro-otter-v1 capability.',
        400,
      )
    const authMode = configSnapshot.microOtterAuthMode
    if (authMode === 'auto' || authMode === undefined) {
      delete configSnapshot.microOtterAuthMode
      const credentials = decryptOtterCredentials(encryptedCredentials)
      const selected: Array<Record<string, unknown>> = []
      for (const value of asCredentialList(credentials.microOtterCredentials)) {
        if (!value || typeof value !== 'object' || Array.isArray(value)) continue
        const {
          authMode: entryMode,
          username,
          password,
          clientCertPem,
          clientKeyPem,
        } = value as Record<string, unknown>
        if (
          (entryMode === undefined || entryMode === 'password') &&
          typeof password === 'string' &&
          password.length > 0
        ) {
          selected.push({
            authMode: 'password',
            ...(typeof username === 'string' ? { username } : {}),
            password,
          })
        } else if (
          (entryMode === undefined || entryMode === 'mtls_pq') &&
          typeof clientCertPem === 'string' &&
          clientCertPem.trim() &&
          typeof clientKeyPem === 'string' &&
          clientKeyPem.trim()
        ) {
          selected.push({ authMode: 'mtls_pq', clientCertPem, clientKeyPem })
        } else if (entryMode === 'none') {
          selected.push({ authMode: 'none' })
        }
      }
      if (selected.length > 0) {
        if (selected.length < 8 && !selected.some((entry) => entry.authMode === 'none')) {
          selected.push({ authMode: 'none' })
        }
        credentials.microOtterCredentials = selected
        runEncryptedCredentials = encryptOtterCredentials(credentials)
      } else if ('microOtterCredentials' in credentials) {
        delete credentials.microOtterCredentials
        runEncryptedCredentials =
          Object.keys(credentials).length > 0 ? encryptOtterCredentials(credentials) : null
      }
    } else if (authMode === 'password' || authMode === 'mtls_pq') {
      const credentials = decryptOtterCredentials(encryptedCredentials)
      const selected = []
      for (const value of asCredentialList(credentials.microOtterCredentials)) {
        if (!value || typeof value !== 'object' || Array.isArray(value)) continue
        const {
          authMode: entryMode,
          username,
          password,
          clientCertPem,
          clientKeyPem,
        } = value as Record<string, unknown>
        if (entryMode !== undefined && entryMode !== authMode) continue
        if (authMode === 'password' && typeof password === 'string' && password.length > 0) {
          selected.push({
            authMode,
            ...(typeof username === 'string' ? { username } : {}),
            password,
          })
        }
        if (
          authMode === 'mtls_pq' &&
          typeof clientCertPem === 'string' &&
          clientCertPem.trim() &&
          typeof clientKeyPem === 'string' &&
          clientKeyPem.trim()
        ) {
          selected.push({ authMode, clientCertPem, clientKeyPem })
        }
      }
      if (!selected.length) {
        if (
          authMode === 'mtls_pq' &&
          Array.isArray(scanner.capabilities) &&
          scanner.capabilities.includes('micro-otter-client-cert-v1')
        ) {
          if ('microOtterCredentials' in credentials) {
            delete credentials.microOtterCredentials
            runEncryptedCredentials =
              Object.keys(credentials).length > 0 ? encryptOtterCredentials(credentials) : null
          }
        } else {
          throw new APIError(
            authMode === 'password'
              ? 'Micro-Otter password authentication requires a stored Micro-Otter password credential.'
              : 'Micro-Otter mutual PQ-TLS authentication requires a stored Micro-Otter client certificate and private key (or a scanner supporting micro-otter-client-cert-v1).',
            400,
          )
        }
      } else {
        credentials.microOtterCredentials = selected
        runEncryptedCredentials = encryptOtterCredentials(credentials)
      }
    }
    if (Array.isArray(configSnapshot.microOtterTargets) && !configSnapshot.microOtterTargets.length)
      delete configSnapshot.microOtterTargets
    if (
      typeof configSnapshot.microOtterCaPem === 'string' &&
      !configSnapshot.microOtterCaPem.trim()
    )
      delete configSnapshot.microOtterCaPem
    if (
      configSnapshot.microOtterPinnedFingerprints &&
      typeof configSnapshot.microOtterPinnedFingerprints === 'object' &&
      !Object.keys(configSnapshot.microOtterPinnedFingerprints as Record<string, unknown>).length
    )
      delete configSnapshot.microOtterPinnedFingerprints
  } else {
    for (const key of [
      'microOtter',
      'microOtterPort',
      'microOtterAuthMode',
      'microOtterTargets',
      'microOtterTimeoutSeconds',
      'microOtterCaPem',
      'microOtterPinnedFingerprints',
    ])
      delete configSnapshot[key]
  }
  if (configSnapshot.microOtter !== true || configSnapshot.microOtterAuthMode === 'none') {
    const credentials = decryptOtterCredentials(encryptedCredentials)
    if ('microOtterCredentials' in credentials) {
      delete credentials.microOtterCredentials
      runEncryptedCredentials =
        Object.keys(credentials).length > 0 ? encryptOtterCredentials(credentials) : null
    }
  }
  return {
    configSnapshot,
    importOverridesSnapshot: {
      assetOverrides: getAssetOverrides(profile.assetOverrides),
      customFieldOverrides: profile.customFieldOverrides || {},
    },
    encryptedCredentialsSnapshot: runEncryptedCredentials,
    name: schedule?.name ? `${profile.name} — ${schedule.name}` : profile.name,
    profile: profile.id,
    ...(schedule ? { schedule: schedule.id } : {}),
    ...(scheduledFor ? { scheduledFor: scheduledFor.toISOString() } : {}),
    site: siteID,
    scanner: String(scanner.id),
    status: 'queued' as const,
  }
}

const isActiveRun = (run: OtterRun) => activeRunStatuses.includes(run.status)
const activeUpdateStatuses = ['queued', 'downloading', 'verified', 'installing'] as const
const terminalUpdateStatuses = ['completed', 'failed', 'rolled-back'] as const
const leaseExpiredMessage =
  'Scanner lease expired because no heartbeat was received before the deadline. The scanner may have stopped or lost its controller connection.'

const expireRun = async (req: PayloadRequest, run: OtterRun, scanner: OtterScanner, now: Date) => {
  await req.payload.update({
    collection: 'otter-runs',
    id: run.id,
    overrideAccess: true,
    req,
    data: {
      status: 'expired',
      completedAt: now.toISOString(),
      message: leaseExpiredMessage,
    },
  })
  if (String(relationshipID(scanner.currentRun)) !== String(run.id)) return
  await req.payload.update({
    collection: 'otter-scanners',
    context: { otterScannerUpdate: true },
    id: scanner.id,
    overrideAccess: true,
    req,
    data: { currentRun: null },
  })
  scanner.currentRun = null
}

/** Expire abandoned assignments without relying on another scanner poll. */
export const expireOtterLeases = async (payload: Payload, now = new Date()) => {
  const req = await systemRequest(payload)
  // A crash or partition can expire more assignments than one page holds; drain every page.
  let after: string | undefined
  for (;;) {
    const stale = await payload.find({
      collection: 'otter-runs',
      depth: 0,
      limit: 100,
      overrideAccess: true,
      req,
      sort: 'id',
      where: {
        and: [
          ...(after ? [{ id: { greater_than: after } }] : []),
          { status: { in: activeRunStatuses } },
          {
            or: [
              { leaseExpiresAt: { less_than_equal: now.toISOString() } },
              { leaseExpiresAt: { exists: false } },
            ],
          },
        ],
      },
    })
    for (const candidate of stale.docs) {
      await inTransaction(req, async () => {
        const run = await payload.findByID({
          collection: 'otter-runs',
          depth: 0,
          id: candidate.id,
          overrideAccess: true,
          req,
        })
        if (!isActiveRun(run) || !isRunLeaseExpired(run, now)) return
        const scannerID = relationshipID(run.scanner)
        if (!scannerID) {
          await payload.update({
            collection: 'otter-runs',
            id: run.id,
            overrideAccess: true,
            req,
            data: {
              status: 'expired',
              completedAt: now.toISOString(),
              message: leaseExpiredMessage,
            },
          })
          return
        }
        const scanner = await payload.findByID({
          collection: 'otter-scanners',
          depth: 0,
          id: String(scannerID),
          overrideAccess: true,
          req,
        })
        await expireRun(req, run, scanner, now)
      })
    }
    if (stale.docs.length < 100) break
    after = stale.docs.at(-1)!.id
  }
}

const cancelBlockedRun = async (req: PayloadRequest, run: OtterRun): Promise<OtterRun> =>
  run.status === 'cancel-requested'
    ? run
    : req.payload.update({
        collection: 'otter-runs',
        id: run.id,
        overrideAccess: true,
        req,
        data: { status: 'cancel-requested', message: IMPORTS_BLOCKED_MESSAGE },
      })

const assignJob = async (
  req: PayloadRequest,
  scanner: OtterScanner,
  now: Date,
  getActiveUpdate: () => ReturnType<typeof activeUpdateFor>,
  blocked: boolean,
) => {
  const activeID = relationshipID(scanner.currentRun)
  if (activeID) {
    const active = await req.payload.findByID({
      collection: 'otter-runs',
      depth: 0,
      id: String(activeID),
      overrideAccess: true,
      req,
    })
    if (isActiveRun(active)) {
      if (!isRunLeaseExpired(active, now)) return blocked ? cancelBlockedRun(req, active) : active
      await expireRun(req, active, scanner, now)
    } else {
      await req.payload.update({
        collection: 'otter-scanners',
        context: { otterScannerUpdate: true },
        id: scanner.id,
        overrideAccess: true,
        req,
        data: { currentRun: null },
      })
      scanner.currentRun = null
    }
  }

  if (blocked) return undefined
  if (await getActiveUpdate()) return undefined
  const schedules = await req.payload.find({
    collection: 'otter-schedules',
    depth: 0,
    limit: 100,
    overrideAccess: true,
    pagination: false,
    req,
    sort: 'nextRunAt',
    where: {
      and: [
        { scanner: { equals: scanner.id } },
        { enabled: { equals: true } },
        { nextRunAt: { less_than_equal: now.toISOString() } },
      ],
    },
  })
  for (const schedule of schedules.docs) {
    const due = dueOccurrence(
      schedule as unknown as import('./scheduling').ScheduleInput & { nextRunAt?: string },
      now,
    )
    if (!due) continue
    const profileID = relationshipID(schedule.profile)
    const input = await runInput(req, scanner, String(profileID), schedule, due.occurrence)
    const occurrenceKey = `${schedule.id}:${due.occurrence.toISOString()}`
    const existing = await req.payload.find({
      collection: 'otter-runs',
      depth: 0,
      limit: 1,
      overrideAccess: true,
      pagination: false,
      req,
      where: { scheduleOccurrenceKey: { equals: occurrenceKey } },
    })
    if (!existing.docs.length)
      await req.payload.create({
        collection: 'otter-runs',
        data: { ...input, scheduleOccurrenceKey: occurrenceKey },
        overrideAccess: true,
        req,
      })
    await req.payload.update({
      collection: 'otter-schedules',
      id: schedule.id,
      overrideAccess: true,
      req,
      context: { otterSchedulerUpdate: true },
      data: {
        enabled: schedule.scheduleType === 'once' ? false : schedule.enabled,
        nextRunAt: due.nextRunAt || null,
      },
    })
  }

  const pending = await req.payload.find({
    collection: 'otter-runs',
    depth: 0,
    limit: 1,
    overrideAccess: true,
    pagination: false,
    req,
    sort: 'createdAt',
    where: { and: [{ scanner: { equals: scanner.id } }, { status: { equals: 'queued' } }] },
  })
  const run = pending.docs[0]
  if (!run) return undefined
  const leaseExpiresAt = new Date(now.getTime() + OTTER_RUN_LEASE_MS).toISOString()
  const assigned = await req.payload.update({
    collection: 'otter-runs',
    id: run.id,
    overrideAccess: true,
    req,
    data: { assignedAt: now.toISOString(), leaseExpiresAt, status: 'assigned' },
  })
  await req.payload.update({
    collection: 'otter-scanners',
    context: { otterScannerUpdate: true },
    id: scanner.id,
    overrideAccess: true,
    req,
    data: { currentRun: String(run.id) },
  })
  scanner.currentRun = String(run.id)
  return assigned
}

const jobResponse = async (run: OtterRun, scanner: OtterScanner, req: PayloadRequest) => {
  if (run.status === 'cancel-requested') return { action: 'cancel', runID: String(run.id) }
  if (
    !run.configSnapshot ||
    typeof run.configSnapshot !== 'object' ||
    Array.isArray(run.configSnapshot)
  )
    throw new APIError('Stored Otter run configuration is invalid.', 500)
  const configuration = run.configSnapshot as Record<string, unknown>
  requireCustomSelfReportCapability(configuration, scanner.capabilities)
  return {
    action: 'run',
    run: {
      configuration: {
        ...configuration,
        serverUrl: await publicControllerURL(req),
        site: String(relationshipID(scanner.site)),
      },
      credentials: decryptOtterCredentials(run.encryptedCredentialsSnapshot),
      id: String(run.id),
      leaseExpiresAt: run.leaseExpiresAt,
      uploadPath: '/api/asset-imports',
    },
  }
}

export const otterOverview: Endpoint['handler'] = async (req) => {
  const authorization = await requireHuman(req)
  const scanners = await req.payload.find({
    collection: 'otter-scanners',
    depth: 1,
    limit: 200,
    overrideAccess: false,
    req,
    sort: 'name',
  })
  const scannerIDs = scanners.docs.map((scanner) => String(scanner.id))
  const [schedules, runs] = await Promise.all([
    req.payload.find({
      collection: 'otter-schedules',
      depth: 0,
      limit: 500,
      overrideAccess: false,
      req,
      sort: 'nextRunAt',
      where: authorization.isAdmin
        ? { scanner: { in: scannerIDs } }
        : {
            and: [{ scanner: { in: scannerIDs } }, { site: { in: authorization.readableSiteIDs } }],
          },
    }),
    req.payload.find({
      collection: 'otter-runs',
      depth: 0,
      limit: 100,
      overrideAccess: false,
      req,
      sort: '-createdAt',
      where: { scanner: { in: scannerIDs } },
    }),
  ])
  const profiles = await req.payload.find({
    collection: 'otter-profiles',
    depth: 0,
    limit: 500,
    overrideAccess: false,
    req,
    sort: 'name',
    where: { scanner: { in: scannerIDs } },
  })
  const sites = await req.payload.find({
    collection: 'sites',
    depth: 0,
    limit: 1000,
    overrideAccess: false,
    req,
    sort: 'path',
    where: authorization.isAdmin ? {} : { id: { in: authorization.readableSiteIDs } },
  })
  const writableSites = await req.payload.find({
    collection: 'sites',
    depth: 0,
    limit: 1000,
    overrideAccess: false,
    req,
    sort: 'path',
    where: {
      and: [
        importableSitesWhere,
        ...(authorization.isAdmin ? [] : [{ id: { in: authorization.writableSiteIDs } }]),
      ],
    },
  })
  const controllerURL = await configuredControllerURL(req.payload, req)
  return json({
    controllerUrl: controllerURL ? await publicControllerURL(req, controllerURL) : '',
    runs: runs.docs.map(
      ({
        id,
        name,
        scanner,
        status,
        scheduledFor,
        completedAt,
        progress,
        message,
        import: imported,
      }) => ({
        id,
        name,
        scanner: String(relationshipID(scanner)),
        status,
        scheduledFor,
        completedAt,
        progress,
        message,
        import: relationshipID(imported),
      }),
    ),
    scanners: scanners.docs.map(
      ({
        id,
        name,
        site,
        enabled,
        enrolledAt,
        interfaces,
        networkAdapters,
        computerName,
        inventoryReportedAt,
        lastSeenAt,
        version,
        osVersion,
        capabilities,
        currentRun,
      }) => ({
        id,
        name,
        site: String(relationshipID(site) ?? ''),
        enabled,
        enrolled: Boolean(enrolledAt),
        enrolledAt,
        lastSeenAt,
        version,
        osVersion,
        capabilities: Array.isArray(capabilities)
          ? capabilities.filter((entry): entry is string => typeof entry === 'string')
          : [],
        interfaces: Array.isArray(interfaces)
          ? interfaces.filter((entry): entry is string => typeof entry === 'string')
          : [],
        computerName,
        networkAdapters: Array.isArray(networkAdapters) ? networkAdapters : [],
        inventoryReportedAt,
        currentRun: relationshipID(currentRun),
        nextRunAt: schedules.docs
          .filter(
            (schedule) =>
              String(relationshipID(schedule.scanner)) === String(id) && schedule.enabled,
          )
          .map((schedule) => schedule.nextRunAt)
          .filter(Boolean)
          .sort()[0],
        lastRun: runs.docs.find((run) => String(relationshipID(run.scanner)) === String(id)),
      }),
    ),
    profiles: profiles.docs.map(({ id, name, scanner, site, credentialsConfigured }) => ({
      id,
      name,
      scanner: String(relationshipID(scanner)),
      site: String(relationshipID(site)),
      credentialsConfigured,
    })),
    sites: sites.docs.map(({ id, name, path }) => ({ id, name: path || name })),
    writableSites: writableSites.docs.map(({ id, name, path }) => ({ id, name: path || name })),
  })
}

const scannerMicroOtterClientCertSummary = (scanner: OtterScanner) => {
  const pending = Boolean(
    scanner.microOtterClientCertRequestId &&
    scanner.microOtterClientCertRequestId !== scanner.microOtterClientCertFulfilledRequestId,
  )
  return {
    status: pending ? 'pending' : (scanner.microOtterClientCertStatus ?? 'uninitialized'),
    pending,
    caCertPem: scanner.microOtterClientCaPem ?? null,
    clientCertPem: scanner.microOtterClientCertPem ?? null,
    caFingerprint: scanner.microOtterClientCaFingerprint ?? null,
    clientFingerprint: scanner.microOtterClientCertFingerprint ?? null,
    expiresAt: scanner.microOtterClientCertExpiresAt ?? null,
    error: scanner.microOtterClientCertError ?? null,
  }
}

export const getOtterScanner: Endpoint['handler'] = async (req) => {
  const id = String(req.routeParams?.id || '')
  const scanner = await req.payload.findByID({
    collection: 'otter-scanners',
    depth: 0,
    id,
    overrideAccess: false,
    req,
  })
  await requireHuman(req, scanner.site)
  return json({
    id: String(scanner.id),
    computerName: scanner.computerName,
    networkAdapters: Array.isArray(scanner.networkAdapters) ? scanner.networkAdapters : [],
    version: scanner.version,
    buildTarget: scanner.buildTarget,
    osVersion: scanner.osVersion,
    capabilities: Array.isArray(scanner.capabilities)
      ? scanner.capabilities.filter((entry): entry is string => typeof entry === 'string')
      : [],
    currentUpdate: relationshipID(scanner.currentUpdate),
    microOtterClientCert: scannerMicroOtterClientCertSummary(scanner),
  })
}

const releaseSummary = (release: OtterRelease) => ({
  id: String(release.id),
  version: String(release.version),
  target: String(release.target),
  filesize: Number(release.filesize),
})

export const listOtterReleases: Endpoint['handler'] = async (req) => {
  await requireHuman(req)
  const releases = await req.payload.find({
    collection: 'otter-releases',
    depth: 0,
    limit: 500,
    pagination: false,
    overrideAccess: true,
    req,
    sort: '-createdAt',
  })
  return json({ releases: releases.docs.map((release) => releaseSummary(release)) })
}

export const queueOtterUpdates: Endpoint['handler'] = async (req) => {
  await humanOrigin(req)
  const data = await body(req)
  if (
    typeof data.version !== 'string' ||
    !data.version.trim() ||
    data.version.length > 64 ||
    !Array.isArray(data.scannerIDs) ||
    data.scannerIDs.length < 1 ||
    data.scannerIDs.length > 100 ||
    data.scannerIDs.some((id) => typeof id !== 'string' || !id) ||
    new Set(data.scannerIDs).size !== data.scannerIDs.length
  )
    throw new APIError('Select one to 100 unique scanners and an Otter release version.', 400)

  const version = data.version.trim()
  const auth = await requireHuman(req)
  const { queued, skipped } = await inTransaction(req, async () => {
    const queued: Array<{ id: string; scannerID: string; name: string }> = []
    const skipped: Array<{ scannerID: string; name?: string; reason: string }> = []
    for (const id of data.scannerIDs as string[]) {
      const found = await req.payload
        .findByID({
          collection: 'otter-scanners',
          depth: 0,
          id,
          overrideAccess: false,
          req,
        })
        .catch((error: unknown) => {
          // Inaccessible scanners must look identical to missing ones.
          if (error instanceof APIError && error.status === 404) return null
          throw error
        })
      if (!found) {
        skipped.push({ scannerID: id, reason: 'not available or not accessible' })
        continue
      }
      const scanner = found
      const skip = (reason: string) =>
        skipped.push({ scannerID: String(scanner.id), name: scanner.name, reason })
      if (
        !auth.isAdmin &&
        !auth.writableSiteIDs.includes(String(relationshipID(scanner.site) ?? ''))
      ) {
        skip('no write access to its site')
        continue
      }
      const releases = await req.payload.find({
        collection: 'otter-releases',
        depth: 0,
        limit: 1,
        overrideAccess: true,
        req,
        where: {
          and: [
            { version: { equals: version } },
            { target: { equals: scanner.buildTarget || '' } },
          ],
        },
      })
      const release = releases.docs[0]
      if (!release) {
        skip(`no signed executable for version ${version} and its platform`)
        continue
      }
      if (
        !scanner.enabled ||
        !scanner.enrolledAt ||
        !Array.isArray(scanner.capabilities) ||
        !scanner.capabilities.includes('update-v1')
      ) {
        skip('not enrolled with a compatible update-capable Otter')
        continue
      }
      if (
        typeof scanner.version !== 'string' ||
        compareOtterVersions(version, scanner.version) <= 0
      ) {
        skip('already running this version or a newer one')
        continue
      }

      const existing = await req.payload.find({
        collection: 'otter-updates',
        depth: 0,
        limit: 1,
        overrideAccess: true,
        req,
        where: {
          and: [{ scanner: { equals: scanner.id } }, { status: { in: [...activeUpdateStatuses] } }],
        },
      })
      if (existing.docs.length) {
        skip('already has an update queued or in progress')
        continue
      }

      const update = await req.payload.create({
        collection: 'otter-updates',
        context: { otterUpdateWrite: true },
        data: {
          name: `${scanner.name} to ${version}`,
          site: String(relationshipID(scanner.site)),
          scanner: String(scanner.id),
          release: String(release.id),
          target: String(release.target),
          targetVersion: version,
          binaryDigest: String(release.binaryDigest),
          binarySize: Number(release.filesize),
          previousVersion: scanner.version,
          status: 'queued',
        },
        overrideAccess: true,
        req,
      })
      await req.payload.update({
        collection: 'otter-scanners',
        context: { otterScannerUpdate: true },
        data: { currentUpdate: String(update.id) },
        id: scanner.id,
        overrideAccess: true,
        req,
      })
      queued.push({ id: String(update.id), scannerID: String(scanner.id), name: scanner.name })
    }
    return { queued, skipped }
  })
  return json({ queued, skipped }, 202)
}

const setUpdateStatus = async (
  req: PayloadRequest,
  update: OtterUpdate,
  status: OtterUpdate['status'],
  message?: string,
) => {
  const now = new Date().toISOString()
  const terminal = terminalUpdateStatuses.includes(
    status as (typeof terminalUpdateStatuses)[number],
  )
  await req.payload.update({
    collection: 'otter-updates',
    context: { otterUpdateWrite: true },
    data: {
      status,
      ...(message ? { message } : { message: null }),
      ...(status === 'downloading' && !update.startedAt ? { startedAt: now } : {}),
      ...(terminal ? { completedAt: now } : {}),
    },
    id: String(update.id),
    overrideAccess: true,
    req,
  })
  if (terminal) {
    const scanner = await req.payload.findByID({
      collection: 'otter-scanners',
      depth: 0,
      id: String(relationshipID(update.scanner)),
      overrideAccess: true,
      req,
    })
    if (String(relationshipID(scanner.currentUpdate)) === String(update.id))
      await req.payload.update({
        collection: 'otter-scanners',
        context: { otterScannerUpdate: true },
        data: { currentUpdate: null },
        id: scanner.id,
        overrideAccess: true,
        req,
      })
  }
  return status
}

const activeUpdateFor = async (req: PayloadRequest, scannerID: string) => {
  const found = await req.payload.find({
    collection: 'otter-updates',
    depth: 0,
    limit: 1,
    overrideAccess: true,
    pagination: false,
    req,
    where: {
      and: [{ scanner: { equals: scannerID } }, { status: { in: [...activeUpdateStatuses] } }],
    },
  })
  return found.docs[0]
}

const pollOtterUpdate = async (
  req: PayloadRequest,
  scanner: OtterScanner,
  update: Awaited<ReturnType<typeof activeUpdateFor>>,
) => {
  if (!update) return undefined
  if (
    scanner.version === update.targetVersion &&
    scanner.buildTarget === update.target &&
    scanner.binaryDigest === update.binaryDigest
  ) {
    await setUpdateStatus(req, update, 'completed')
    return {
      action: 'idle',
      retryAfterSeconds: 30,
    }
  }
  if (scanner.buildTarget !== update.target) {
    await setUpdateStatus(
      req,
      update,
      'failed',
      'Scanner platform no longer matches the selected release.',
    )
    return { action: 'idle', retryAfterSeconds: 30 }
  }
  if (
    typeof scanner.version !== 'string' ||
    compareOtterVersions(String(update.targetVersion), scanner.version) <= 0
  ) {
    await setUpdateStatus(
      req,
      update,
      'failed',
      'The selected release is not newer than the scanner.',
    )
    return { action: 'idle', retryAfterSeconds: 30 }
  }
  return {
    action: 'update',
    update: {
      id: String(update.id),
      version: String(update.targetVersion),
      target: String(update.target),
      binaryDigest: String(update.binaryDigest),
      binarySize: Number(update.binarySize),
    },
  }
}

export const downloadOtterUpdate: Endpoint['handler'] = async (req) => {
  const scanner = await scannerDocument(req)
  const id = String(req.routeParams?.id || '')
  const update = await req.payload.findByID({
    collection: 'otter-updates',
    depth: 0,
    id,
    overrideAccess: true,
    req,
  })
  if (
    String(relationshipID(update.scanner)) !== String(scanner.id) ||
    !activeUpdateStatuses.includes(update.status as (typeof activeUpdateStatuses)[number])
  )
    throw new APIError('The update is no longer available to this scanner.', 404)
  const release = await req.payload.findByID({
    collection: 'otter-releases',
    depth: 0,
    id: String(relationshipID(update.release)),
    overrideAccess: true,
    req,
  })
  const filename = typeof release.filename === 'string' ? release.filename : ''
  if (!filename || path.basename(filename) !== filename)
    throw new APIError('The stored Otter release is unavailable.', 500)
  const filepath = path.resolve(
    process.env.OTSERVER_TEST_UPLOAD_DIR || 'import-files',
    'otter-releases',
    filename,
  )
  const root = path.resolve(
    process.env.OTSERVER_TEST_UPLOAD_DIR || 'import-files',
    'otter-releases',
  )
  if (!filepath.startsWith(`${root}${path.sep}`))
    throw new APIError('The stored Otter release path is invalid.', 500)
  const file = await open(filepath, 'r').catch(() => undefined)
  if (!file) throw new APIError('The stored Otter release is unavailable.', 404)
  try {
    const metadata = await file.stat()
    if (
      !metadata.isFile() ||
      metadata.size !== release.filesize ||
      metadata.size > MAX_OTTER_RELEASE_SIZE
    )
      throw new APIError('The stored Otter release size does not match its verified record.', 500)
    const digest = createHash('sha256')
    for await (const chunk of file.createReadStream({ autoClose: false })) digest.update(chunk)
    if (digest.digest('hex') !== release.binaryDigest)
      throw new APIError('The stored Otter release failed its integrity check.', 500)
    if (update.status === 'queued') await setUpdateStatus(req, update, 'downloading')
    const stream = file.createReadStream({ start: 0, end: metadata.size - 1, autoClose: true })
    return new Response(Readable.toWeb(stream) as ReadableStream, {
      headers: {
        'Cache-Control': 'no-store',
        'Content-Length': String(metadata.size),
        'Content-Type': 'application/octet-stream',
        'X-Content-Type-Options': 'nosniff',
      },
    })
  } catch (error) {
    await file.close().catch(() => undefined)
    await setUpdateStatus(
      req,
      update,
      'failed',
      'The stored release failed server-side integrity checks.',
    )
    throw error
  }
}

export const reportOtterUpdate: Endpoint['handler'] = async (req) => {
  const scanner = await scannerDocument(req)
  const id = String(req.routeParams?.id || '')
  const update = await req.payload.findByID({
    collection: 'otter-updates',
    depth: 0,
    id,
    overrideAccess: true,
    req,
  })
  if (String(relationshipID(update.scanner)) !== String(scanner.id))
    throw new APIError('The update is not assigned to this scanner.', 404)
  const data = await body(req)
  if (!['verified', 'installing', 'failed', 'rolled-back'].includes(String(data.status)))
    throw new APIError('The update status is invalid.', 400)
  const status = String(data.status) as OtterUpdate['status']
  if (
    (status === 'verified' && ['verified', 'installing'].includes(update.status)) ||
    (status === 'installing' && update.status === 'installing')
  )
    return json({ id: String(update.id), status: update.status })
  const allowed =
    (status === 'verified' && update.status === 'downloading') ||
    (status === 'installing' && update.status === 'verified') ||
    (status === 'failed' &&
      activeUpdateStatuses.includes(update.status as (typeof activeUpdateStatuses)[number])) ||
    (status === 'rolled-back' && update.status === 'installing')
  if (!allowed) throw new APIError('The update status transition is not allowed.', 409)
  const reasons: Record<string, string> = {
    downloadFailed: 'Otter could not download the selected release.',
    signatureRejected: 'Otter rejected the downloaded executable signature or platform.',
    installationFailed: 'Otter could not safely install the selected release.',
    startupFailed: 'Otter could not start the updated executable.',
  }
  const message = status === 'failed' ? reasons[String(data.reason)] : undefined
  if (status === 'failed' && !message)
    throw new APIError('The update failure reason is invalid.', 400)
  await setUpdateStatus(req, update, status, message)
  return json({ id: String(update.id), status })
}

export const createOtterScanner: Endpoint['handler'] = async (req) => {
  await humanOrigin(req)
  const controllerUrl = await publicControllerURL(req)
  const data = await body(req)
  const name = typeof data.name === 'string' ? data.name.trim() : ''
  if (!name || name.length > 120 || /[\u0000-\u001f]/.test(name))
    throw new APIError('Enter a scanner name of 1 to 120 characters.', 400)
  const site = String(data.site || '')
  await requireHuman(req, site, true)
  const siteDoc = await req.payload.findByID({
    collection: 'sites',
    depth: 0,
    id: site,
    overrideAccess: false,
    req,
  })
  const token = newToken()
  const expiresAt = new Date(Date.now() + 15 * 60_000).toISOString()
  const scanner = await req.payload.create({
    collection: 'otter-scanners',
    data: {
      name,
      site,
      enabled: true,
      enrollmentTokenHash: tokenDigest(token),
      enrollmentExpiresAt: expiresAt,
    },
    overrideAccess: true,
    req,
  })
  return json(
    {
      controllerUrl,
      enrollmentToken: token,
      expiresAt,
      scanner: { id: scanner.id, name, site: siteDoc.name },
    },
    201,
  )
}

export const enrollOtter: Endpoint['handler'] = async (req) => {
  const data = await body(req, 128_000)
  const report = scannerReport(data)
  const token = typeof data.token === 'string' ? data.token : ''
  if (!/^[A-Za-z0-9_-]{40,}$/.test(token))
    throw new APIError('Enrollment token is invalid or expired.', 401)
  const now = new Date().toISOString()
  const scanners = await req.payload.find({
    collection: 'otter-scanners',
    depth: 0,
    limit: 1,
    overrideAccess: true,
    req,
    where: {
      and: [
        { enrollmentTokenHash: { equals: tokenDigest(token) } },
        { enrollmentExpiresAt: { greater_than: now } },
        { credentialHash: { equals: null } },
        { enabled: { equals: true } },
      ],
    },
  })
  const scanner = scanners.docs[0]
  if (!scanner) throw new APIError('Enrollment token is invalid, expired, or already used.', 401)

  const credential = newToken()
  const credentialExpiresAt = new Date(Date.now() + 365 * 86_400_000).toISOString()
  const updated = await inTransaction(req, async () => {
    await assertSiteAllowsImports(scanner.site, req)
    const claimed = await req.payload.update({
      collection: 'otter-scanners',
      context: { otterScannerUpdate: true },
      where: {
        and: [
          { id: { equals: scanner.id } },
          { enrollmentTokenHash: { equals: tokenDigest(token) } },
          { enrollmentExpiresAt: { greater_than: now } },
          { credentialHash: { equals: null } },
        ],
      },
      data: {
        enrollmentTokenHash: null,
        enrollmentExpiresAt: null,
        credentialHash: tokenDigest(credential),
        credentialExpiresAt,
        enrolledAt: now,
        ...report,
        ...(report.computerName !== undefined || report.networkAdapters !== undefined
          ? { inventoryReportedAt: now }
          : {}),
      },
      overrideAccess: true,
      req,
    })
    if (!claimed.docs.length) throw new APIError('Enrollment token was already consumed.', 409)
    return claimed.docs[0]
  })
  return json(
    {
      credential,
      credentialExpiresAt,
      scanner: { id: updated.id, name: updated.name, site: String(relationshipID(updated.site)) },
    },
    201,
  )
}

export const pollOtter: Endpoint['handler'] = async (req) => {
  const scanner = await scannerDocument(req)
  const report = await body(req, 128_000)
  const validated = scannerReport(report)
  const pendingCertRequest = Boolean(
    scanner.microOtterClientCertRequestId &&
    scanner.microOtterClientCertRequestId !== scanner.microOtterClientCertFulfilledRequestId,
  )
  const certRequestFulfilled =
    pendingCertRequest &&
    validated.microOtterClientCertFulfilledRequestId === scanner.microOtterClientCertRequestId
  const pollUpdates: typeof validated =
    pendingCertRequest && !certRequestFulfilled
      ? (() => {
          const rest = { ...validated }
          delete rest.microOtterClientCertStatus
          delete rest.microOtterClientCertError
          delete rest.microOtterClientCertFulfilledRequestId
          return rest
        })()
      : validated

  const now = new Date()
  const lastSeen = Date.parse(scanner.lastSeenAt || '')
  const heartbeatDue = !Number.isFinite(lastSeen) || now.getTime() - lastSeen >= 60_000
  const changed = Object.entries(pollUpdates).some(([key, value]) => {
    if (key === 'internalMicroOtterPolicyExpiresAt') return false
    const current = scanner[key as keyof OtterScanner]
    const comparable =
      key === 'networkAdapters' && Array.isArray(current)
        ? current.map((adapter) => {
            const item = adapter as Record<string, unknown>
            return {
              name: item.name,
              friendlyName: item.friendlyName,
              description: item.description,
              ...(typeof item.macAddress === 'string' ? { macAddress: item.macAddress } : {}),
              ipAddresses: item.ipAddresses,
            }
          })
        : current
    return JSON.stringify(value) !== JSON.stringify(comparable)
  })

  const response = await inTransaction(req, async () => {
    if (heartbeatDue || changed)
      await req.payload.update({
        collection: 'otter-scanners',
        context: { otterScannerUpdate: true },
        id: scanner.id,
        overrideAccess: true,
        req,
        data: {
          lastSeenAt: now.toISOString(),
          ...pollUpdates,
          ...(pollUpdates.computerName !== undefined || pollUpdates.networkAdapters !== undefined
            ? { inventoryReportedAt: now.toISOString() }
            : {}),
        },
      })
    const refreshed = {
      ...scanner,
      ...pollUpdates,
      ...(heartbeatDue || changed ? { lastSeenAt: now.toISOString() } : {}),
    }
    let activeUpdate: ReturnType<typeof activeUpdateFor> | undefined
    const getActiveUpdate = () => (activeUpdate ??= activeUpdateFor(req, String(refreshed.id)))
    const action = await withPollSitePolicy(req, refreshed, async (blocked, passiveIdle) => {
      const run = await assignJob(req, refreshed, now, getActiveUpdate, blocked)
      return run
        ? await jobResponse(run, refreshed, req)
        : ((await pollOtterUpdate(req, refreshed, await getActiveUpdate())) ??
            (await passiveIdle()))
    })
    return {
      ...action,
      ...internalMicroOtterPolicyResponse(
        refreshed,
        pollUpdates.internalMicroOtterPolicyRevision,
        now,
        action.action === 'idle',
      ),
      ...microOtterClientCertRequestResponse(refreshed),
    }
  })
  return json(response)
}

const activeRunForScanner = async (req: PayloadRequest, runID: string) => {
  const scanner = await scannerDocument(req)
  const run = await req.payload.findByID({
    collection: 'otter-runs',
    depth: 0,
    id: runID,
    overrideAccess: true,
    req,
  })
  assertOtterRunOwner(run, scanner)
  return { run, scanner }
}

export const startOtterRun: Endpoint['handler'] = async (req) => {
  const runID = String(req.routeParams?.id || '')
  const result = await inTransaction(req, async () => {
    const { run, scanner } = await activeRunForScanner(req, runID)
    const now = new Date()
    assertCurrentOtterRunLease(run, scanner, now)
    await assertSiteAllowsImports(scanner.site, req)
    if (run.status === 'running') return { status: run.status }
    if (run.status !== 'assigned') throw new APIError('This scan run cannot be started.', 409)
    await req.payload.update({
      collection: 'otter-runs',
      id: run.id,
      overrideAccess: true,
      req,
      data: {
        startedAt: now.toISOString(),
        leaseExpiresAt: new Date(now.getTime() + OTTER_RUN_LEASE_MS).toISOString(),
        status: 'running',
      },
    })
    return { status: 'running', scanner: scanner.id }
  })
  return json(result)
}

export const heartbeatOtterRun: Endpoint['handler'] = async (req) => {
  const runID = String(req.routeParams?.id || '')
  const data = await body(req, 4_000)
  if (
    data.progress !== undefined &&
    (!Number.isInteger(data.progress) || Number(data.progress) < 0 || Number(data.progress) > 100)
  )
    throw new APIError('Progress must be an integer from 0 to 100.', 400)
  const progress = typeof data.progress === 'number' ? data.progress : undefined
  const report = parseInternalMicroOtterReport(data.internalMicroOtter)
  const result = await inTransaction(req, async () => {
    const active = await activeRunForScanner(req, runID)
    const scanner = active.scanner
    let run = active.run
    const now = new Date()
    assertCurrentOtterRunLease(run, scanner, now)
    if (!['assigned', 'running', 'cancel-requested'].includes(run.status))
      throw new APIError('This scan run is no longer active.', 409)
    if (await siteBlocksImports(scanner.site, req)) run = await cancelBlockedRun(req, run)
    let leaseExpiresAt = run.leaseExpiresAt
    if (run.status !== 'cancel-requested') {
      leaseExpiresAt = new Date(now.getTime() + OTTER_RUN_LEASE_MS).toISOString()
      await req.payload.update({
        collection: 'otter-runs',
        id: run.id,
        overrideAccess: true,
        req,
        data: {
          leaseExpiresAt,
          ...(progress !== undefined ? { progress } : {}),
        },
      })
    }
    const lastSeen = Date.parse(scanner.lastSeenAt || '')
    const heartbeatDue = !Number.isFinite(lastSeen) || now.getTime() - lastSeen >= 60_000
    if (heartbeatDue || internalMicroOtterReportChanged(scanner, report))
      await req.payload.update({
        collection: 'otter-scanners',
        context: { otterScannerUpdate: true },
        id: scanner.id,
        overrideAccess: true,
        req,
        data: { ...(heartbeatDue ? { lastSeenAt: now.toISOString() } : {}), ...report },
      })
    return {
      cancelRequested: run.status === 'cancel-requested',
      leaseExpiresAt,
      ...internalMicroOtterPolicyResponse(scanner, report.internalMicroOtterPolicyRevision, now),
    }
  })
  return json(result)
}

export const finishOtterRun: Endpoint['handler'] = async (req) => {
  const runID = String(req.routeParams?.id || '')
  const data = await body(req, 8_000)
  const status = data.status
  if (!['completed', 'partial', 'failed', 'cancelled'].includes(String(status)))
    throw new APIError('Choose a valid terminal run status.', 400)
  const message =
    (typeof data.message === 'string' ? data.message.trim().slice(0, 4000) : '') ||
    (status === 'failed' ? 'Scanner reported a failure without diagnostic details.' : undefined)
  const importID = typeof data.importID === 'string' ? data.importID : undefined
  const result = await inTransaction(req, async () => {
    const { run, scanner } = await activeRunForScanner(req, runID)
    if (['completed', 'partial', 'failed', 'cancelled'].includes(run.status))
      return { status: run.status }
    assertCurrentOtterRunLease(run, scanner, new Date())
    const now = new Date().toISOString()
    if (importID) {
      const imported = await req.payload.find({
        collection: 'asset-imports',
        depth: 0,
        limit: 1,
        overrideAccess: true,
        req,
        where: {
          and: [
            { id: { equals: importID } },
            { scanner: { equals: scanner.id } },
            { otterRun: { equals: run.id } },
          ],
        },
      })
      if (!imported.docs.length)
        throw new APIError('Import does not belong to this scanner run.', 400)
    }
    await req.payload.update({
      collection: 'otter-runs',
      id: run.id,
      overrideAccess: true,
      req,
      data: {
        status: status as 'completed' | 'partial' | 'failed' | 'cancelled',
        completedAt: now,
        progress: status === 'completed' ? 100 : run.progress,
        ...(message ? { message } : {}),
        ...(importID ? { import: importID } : {}),
      },
    })
    await req.payload.update({
      collection: 'otter-scanners',
      context: { otterScannerUpdate: true },
      id: scanner.id,
      overrideAccess: true,
      req,
      data: { currentRun: null },
    })
    const scheduleID = relationshipID(run.schedule)
    if (scheduleID)
      await req.payload.update({
        collection: 'otter-schedules',
        id: String(scheduleID),
        overrideAccess: true,
        req,
        context: { otterSchedulerUpdate: true },
        data: { lastRunAt: now },
      })
    return { status }
  })
  return json(result)
}

export const rotateOtterCredential: Endpoint['handler'] = async (req) => {
  const scanner = await scannerDocument(req)
  const credential = newToken()
  const expiresAt = new Date(Date.now() + 365 * 86_400_000).toISOString()
  await req.payload.update({
    collection: 'otter-scanners',
    context: { otterScannerUpdate: true },
    id: scanner.id,
    overrideAccess: true,
    req,
    data: { credentialHash: tokenDigest(credential), credentialExpiresAt: expiresAt },
  })
  return json({ credential, credentialExpiresAt: expiresAt })
}

export const saveOtterCredentials: Endpoint['handler'] = async (req) => {
  await humanOrigin(req)
  const id = String(req.routeParams?.id || '')
  const data = await body(req, 262_144)
  const result = await inTransaction(req, async () => {
    const profile = await humanOtterProfile(req, id, true)
    const revision = otterCredentialRevision(profile.encryptedCredentials)
    if (data.revision !== revision)
      throw new APIError('Credentials changed in another session. Refresh and try again.', 409)

    const current = decryptOtterCredentials(profile.encryptedCredentials)
    const credentials = editOtterCredentials(current, data)
    const encryptedCredentials =
      Object.keys(credentials).length > 0 ? encryptOtterCredentials(credentials) : null
    await req.payload.update({
      collection: 'otter-profiles',
      id,
      overrideAccess: true,
      context: { otterCredentialWrite: true },
      req,
      data: {
        encryptedCredentials,
        credentialsConfigured: Boolean(encryptedCredentials),
      },
    })
    return otterCredentialState(encryptedCredentials)
  })
  return json(result)
}

const humanOtterProfile = async (req: PayloadRequest, id: string, write: boolean) => {
  const readableProfile = await req.payload.findByID({
    collection: 'otter-profiles',
    depth: 0,
    id,
    overrideAccess: false,
    user: req.user || undefined,
    req,
  })
  await requireHuman(req, readableProfile.site, write)
  return req.payload.findByID({
    collection: 'otter-profiles',
    depth: 0,
    id,
    overrideAccess: true,
    req,
  })
}

const otterCredentialRevision = (encrypted?: string | null) =>
  encrypted ? createHash('sha256').update(encrypted).digest('hex') : null

const asCredentialList = (value: unknown) =>
  Array.isArray(value) ? value : value === undefined ? [] : [value]

const hasCredentialSecret = (value: unknown, fields: string[]) =>
  Boolean(
    value &&
    typeof value === 'object' &&
    fields.some((field) => {
      const secret = (value as Record<string, unknown>)[field]
      return typeof secret === 'string' && secret.length > 0
    }),
  )

const otterCredentialState = (encrypted?: string | null) => {
  const credentials = decryptOtterCredentials(encrypted)
  const entries: Array<Record<string, string>> = []
  for (const [index, value] of asCredentialList(credentials.snmp).entries()) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) continue
    const entry = value as Record<string, unknown>
    entries.push({
      id: `snmp:${index}`,
      type: 'snmp',
      ...(typeof entry.version === 'string' ? { version: entry.version } : {}),
      ...(typeof entry.username === 'string' ? { username: entry.username } : {}),
      ...(typeof entry.contextName === 'string' ? { contextName: entry.contextName } : {}),
      ...(typeof entry.authProtocol === 'string' ? { authProtocol: entry.authProtocol } : {}),
      ...(typeof entry.privacyProtocol === 'string'
        ? { privacyProtocol: entry.privacyProtocol }
        : {}),
    })
  }
  for (const [index, value] of asCredentialList(credentials.opcuaCredentials).entries()) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) continue
    const username = (value as Record<string, unknown>).username
    entries.push({
      id: `opcua:${index}`,
      type: 'opcua',
      ...(typeof username === 'string' ? { username } : {}),
    })
  }
  if ('opcuaUsername' in credentials || 'opcuaPassword' in credentials)
    entries.push({
      id: 'opcuaFallback',
      type: 'opcua-fallback',
      ...(typeof credentials.opcuaUsername === 'string'
        ? { username: credentials.opcuaUsername }
        : {}),
    })
  for (const [index, value] of asCredentialList(credentials.microOtterCredentials).entries()) {
    if (!value || typeof value !== 'object' || Array.isArray(value)) continue
    const entry = value as Record<string, unknown>
    const hasPassword = typeof entry.password === 'string' && entry.password.length > 0
    const hasClientCert =
      typeof entry.clientCertPem === 'string' && entry.clientCertPem.trim().length > 0
    const inferredMode =
      typeof entry.authMode === 'string'
        ? entry.authMode
        : hasClientCert
          ? 'mtls_pq'
          : hasPassword
            ? 'password'
            : 'none'
    entries.push({
      id: `micro-otter:${index}`,
      type: 'micro-otter',
      authMode: inferredMode,
      ...(typeof entry.username === 'string' && entry.username ? { username: entry.username } : {}),
      ...(hasClientCert ? { clientCertConfigured: 'true' } : {}),
      ...(hasPassword ? { passwordConfigured: 'true' } : {}),
    })
  }
  return {
    credentialsConfigured: entries.length > 0,
    revision: otterCredentialRevision(encrypted),
    entries,
  }
}

const editOtterCredentials = (current: Record<string, unknown>, data: Record<string, unknown>) => {
  if (data.action === 'clear') return {}

  const credentials = structuredClone(current)
  if (data.action === 'add') {
    const added = validateOtterCredentials(data.credentials)
    if (!Object.keys(added).length)
      throw new APIError('Add at least one SNMP, OPC UA, or Micro-Otter credential.', 400)
    for (const key of ['snmp', 'opcuaCredentials', 'microOtterCredentials'] as const) {
      const items = [...asCredentialList(credentials[key]), ...asCredentialList(added[key])]
      if (items.length) credentials[key] = items
    }
    if ('opcuaUsername' in added || 'opcuaPassword' in added) {
      if ('opcuaUsername' in credentials || 'opcuaPassword' in credentials)
        throw new APIError('The OPC UA fallback already exists. Replace it instead.', 409)
      for (const key of ['opcuaUsername', 'opcuaPassword'] as const)
        if (key in added) credentials[key] = added[key]
    }
  } else if (data.action === 'remove' || data.action === 'replace') {
    if (typeof data.id !== 'string') throw new APIError('Select a credential entry.', 400)
    const fallback = data.id === 'opcuaFallback'
    const match = /^(snmp|opcua|micro-otter):(\d+)$/.exec(data.id)
    if (!fallback && !match) throw new APIError('The credential entry is invalid.', 400)

    if (fallback) {
      if (!('opcuaUsername' in credentials || 'opcuaPassword' in credentials))
        throw new APIError('The credential entry no longer exists.', 409)
      const hadSecret = hasCredentialSecret({ password: credentials.opcuaPassword }, ['password'])
      delete credentials.opcuaUsername
      delete credentials.opcuaPassword
      if (data.action === 'replace') {
        const replacement = validateOtterCredentials(data.credentials)
        if (!('opcuaUsername' in replacement || 'opcuaPassword' in replacement))
          throw new APIError('Enter the replacement OPC UA credential.', 400)
        if (
          hadSecret &&
          !hasCredentialSecret({ password: replacement.opcuaPassword }, ['password'])
        )
          throw new APIError('Enter a new password to replace this credential.', 400)
        for (const key of ['opcuaUsername', 'opcuaPassword'] as const)
          if (key in replacement) credentials[key] = replacement[key]
      }
    } else {
      const key =
        match![1] === 'snmp'
          ? 'snmp'
          : match![1] === 'opcua'
            ? 'opcuaCredentials'
            : 'microOtterCredentials'
      const index = Number(match![2])
      const existing = asCredentialList(credentials[key])
      if (!Number.isSafeInteger(index) || index >= existing.length)
        throw new APIError('The credential entry no longer exists.', 409)
      if (data.action === 'remove') existing.splice(index, 1)
      else {
        const replacement = validateOtterCredentials(
          key === 'snmp'
            ? { snmp: [data.credentials] }
            : key === 'opcuaCredentials'
              ? { opcuaCredentials: [data.credentials] }
              : { microOtterCredentials: [data.credentials] },
        )
        const next = asCredentialList(replacement[key])[0]
        const secretFields =
          key === 'snmp'
            ? ['community', 'authPassword', 'privacyPassword']
            : key === 'opcuaCredentials'
              ? ['password']
              : ['password', 'clientKeyPem']
        if (
          hasCredentialSecret(existing[index], secretFields) &&
          !hasCredentialSecret(next, secretFields)
        )
          throw new APIError('Enter a new secret to replace this credential.', 400)
        existing[index] = next
      }
      if (existing.length) credentials[key] = existing
      else delete credentials[key]
    }
  } else {
    throw new APIError('Choose whether to add, replace, remove, or clear credentials.', 400)
  }

  return validateOtterCredentials(credentials)
}

export const getOtterCredentials: Endpoint['handler'] = async (req) => {
  const profile = await humanOtterProfile(req, String(req.routeParams?.id || ''), false)
  return json(otterCredentialState(profile.encryptedCredentials))
}

const internalMicroOtterPolicyResponse = (
  scanner: OtterScanner,
  appliedRevision: string | null | undefined,
  now: Date,
  idle = false,
) => {
  const capabilities = Array.isArray(scanner.capabilities) ? scanner.capabilities : []
  const leased = capabilities.includes('internal-micro-otter-lease-v1')
  if (!leased && !(idle && capabilities.includes('internal-micro-otter-v1'))) return {}
  const encrypted = scanner.internalMicroOtterEncryptedPassword
  const revision = tokenDigest(JSON.stringify([scanner.internalMicroOtter, encrypted]))
  const lease = {
    internalMicroOtterLease: {
      revision,
      expiresAt: new Date(now.getTime() + INTERNAL_MICRO_OTTER_LEASE_MS).toISOString(),
    },
  }
  let policy
  try {
    policy = internalMicroOtterPolicyForScanner(scanner)
  } catch {
    // A credential decryption failure is a failed refresh, independent of the run.
    return {}
  }
  if (leased && appliedRevision === revision) return lease
  return { ...(leased ? lease : {}), internalMicroOtter: policy }
}

const internalMicroOtterPolicyForScanner = (scanner: OtterScanner) => {
  const cfg =
    scanner.internalMicroOtter &&
    typeof scanner.internalMicroOtter === 'object' &&
    !Array.isArray(scanner.internalMicroOtter)
      ? (scanner.internalMicroOtter as Record<string, unknown>)
      : undefined
  if (!cfg || cfg.enabled !== true) return { enabled: false }
  const authMode = typeof cfg.authMode === 'string' ? cfg.authMode : 'password'
  let password: string | undefined
  if (authMode === 'password') {
    const encrypted =
      typeof scanner.internalMicroOtterEncryptedPassword === 'string'
        ? scanner.internalMicroOtterEncryptedPassword
        : null
    if (!encrypted) return { enabled: false }
    const decrypted = decryptOtterCredentials(encrypted)
    if (typeof decrypted.password !== 'string' || !decrypted.password.trim()) {
      throw new Error('Configured internal Micro-Otter password is invalid.')
    }
    password = decrypted.password
  }
  const sections =
    cfg.sections && typeof cfg.sections === 'object' && !Array.isArray(cfg.sections)
      ? (cfg.sections as Record<string, unknown>)
      : {}
  return {
    enabled: true,
    port: typeof cfg.port === 'number' ? cfg.port : 7984,
    listenAddresses:
      Array.isArray(cfg.listenAddresses) && cfg.listenAddresses.length
        ? cfg.listenAddresses
        : ['0.0.0.0'],
    allowedNetworks:
      Array.isArray(cfg.allowedNetworks) && cfg.allowedNetworks.length
        ? cfg.allowedNetworks
        : ['127.0.0.0/8'],
    authMode,
    username:
      typeof cfg.username === 'string' && cfg.username.trim() ? cfg.username.trim() : 'otter',
    ...(password ? { password } : {}),
    ...(authMode === 'mtls_pq' && typeof cfg.clientCaPem === 'string' && cfg.clientCaPem.trim()
      ? { clientCaPem: cfg.clientCaPem }
      : {}),
    sections: {
      identity: sections.identity !== false,
      hardware: sections.hardware !== false,
      os: sections.os !== false,
      network: sections.network !== false,
      software: sections.software !== false,
      security: sections.security !== false,
    },
    ...(Array.isArray(cfg.excludeFields) && cfg.excludeFields.length
      ? { excludeFields: cfg.excludeFields }
      : {}),
  }
}

const microOtterClientCertRequestResponse = (scanner: OtterScanner) => {
  const capabilities = Array.isArray(scanner.capabilities) ? scanner.capabilities : []
  if (!capabilities.includes('micro-otter-client-cert-v1')) return {}
  if (
    !scanner.microOtterClientCertRequestId ||
    scanner.microOtterClientCertRequestId === scanner.microOtterClientCertFulfilledRequestId
  )
    return {}
  return {
    microOtterClientCertRequest: {
      requestId: scanner.microOtterClientCertRequestId,
      action: scanner.microOtterClientCertRequestAction === 'regenerate' ? 'regenerate' : 'ensure',
    },
  }
}

export const requestMicroOtterClientCert: Endpoint['handler'] = async (req) => {
  await humanOrigin(req)
  const id = String(req.routeParams?.id || '')
  const data = await body(req)
  const action = data.action === undefined ? 'ensure' : data.action
  if (action !== 'ensure' && action !== 'regenerate')
    throw new APIError('action must be "ensure" or "regenerate".', 400)
  const result = await inTransaction(req, async () => {
    const scanner = await req.payload.findByID({
      collection: 'otter-scanners',
      depth: 0,
      id,
      overrideAccess: false,
      req,
    })
    await requireHuman(req, scanner.site, true)
    const capabilities = Array.isArray(scanner.capabilities) ? scanner.capabilities : []
    if (!capabilities.includes('micro-otter-client-cert-v1'))
      throw new APIError(
        'This scanner does not advertise the micro-otter-client-cert-v1 capability. Upgrade Otter to generate client certificates remotely.',
        400,
      )
    const requestId = randomUUID()
    const updated = await req.payload.update({
      collection: 'otter-scanners',
      id: scanner.id,
      overrideAccess: true,
      context: { otterScannerUpdate: true },
      req,
      data: {
        microOtterClientCertRequestId: requestId,
        microOtterClientCertRequestAction: action,
        microOtterClientCertStatus: 'pending',
        microOtterClientCertError: null,
      },
    })
    return { microOtterClientCert: scannerMicroOtterClientCertSummary(updated) }
  })
  return json(result, 202)
}

export const getInternalMicroOtterCredentials: Endpoint['handler'] = async (req) => {
  const id = String(req.routeParams?.id || '')
  const scanner = await req.payload.findByID({
    collection: 'otter-scanners',
    depth: 0,
    id,
    overrideAccess: false,
    req,
  })
  await requireHuman(req, scanner.site, false)
  return json({ configured: Boolean(scanner.internalMicroOtterPasswordConfigured) })
}

export const setInternalMicroOtterCredentials: Endpoint['handler'] = async (req) => {
  await humanOrigin(req)
  const id = String(req.routeParams?.id || '')
  const data = await body(req)
  const result = await inTransaction(req, async () => {
    const scanner = await req.payload.findByID({
      collection: 'otter-scanners',
      depth: 0,
      id,
      overrideAccess: false,
      req,
    })
    await requireHuman(req, scanner.site, true)
    const clear = data.clear === true
    let encrypted: string | null = null
    if (!clear) {
      if (typeof data.password !== 'string' || !data.password.trim() || data.password.length > 512)
        throw new APIError('Enter a valid non-empty password (at most 512 characters).', 400)
      encrypted = encryptOtterCredentials({ password: data.password })
    }
    await req.payload.update({
      collection: 'otter-scanners',
      id: scanner.id,
      overrideAccess: true,
      context: { otterScannerUpdate: true },
      req,
      data: {
        internalMicroOtterEncryptedPassword: encrypted,
        internalMicroOtterPasswordConfigured: Boolean(encrypted),
      },
    })
    return { configured: Boolean(encrypted) }
  })
  return json(result)
}

export const runOtterNow: Endpoint['handler'] = async (req) => {
  await humanOrigin(req)
  const data = await body(req)
  const run = await inTransaction(req, async () => {
    const scanner = await req.payload.findByID({
      collection: 'otter-scanners',
      depth: 0,
      id: String(data.scannerID || ''),
      overrideAccess: false,
      req,
    })
    await requireHuman(req, scanner.site, true)
    if (!scanner.enabled) throw new APIError('Enable the scanner before scheduling a run.', 409)
    const pending = await req.payload.count({
      collection: 'otter-runs',
      overrideAccess: true,
      req,
      where: { and: [{ scanner: { equals: scanner.id } }, { status: { equals: 'queued' } }] },
    })
    if (pending.totalDocs >= 20) throw new APIError('This scanner already has 20 queued runs.', 429)
    const input = await runInput(req, scanner, data.profileID)
    return req.payload.create({
      collection: 'otter-runs',
      data: input,
      overrideAccess: true,
      req,
    })
  })
  return json({ id: run.id, status: run.status }, 201)
}

export const cancelOtterRun: Endpoint['handler'] = async (req) => {
  await humanOrigin(req)
  const id = String(req.routeParams?.id || '')
  const result = await inTransaction(req, async () => {
    const run = await req.payload.findByID({
      collection: 'otter-runs',
      depth: 0,
      id,
      overrideAccess: false,
      req,
    })
    await requireHuman(req, run.site, true)
    if (run.status === 'queued') {
      await req.payload.update({
        collection: 'otter-runs',
        id,
        overrideAccess: true,
        req,
        data: { status: 'cancelled', completedAt: new Date().toISOString() },
      })
      return { status: 'cancelled' }
    }
    if (['assigned', 'running'].includes(run.status)) {
      await req.payload.update({
        collection: 'otter-runs',
        id,
        overrideAccess: true,
        req,
        data: { status: 'cancel-requested' },
      })
      return { status: 'cancel-requested' }
    }
    return { status: run.status }
  })
  return json(result)
}

export const revokeOtterScanner: Endpoint['handler'] = async (req) => {
  await humanOrigin(req)
  const id = String(req.routeParams?.id || '')
  await inTransaction(req, async () => {
    const scanner = await req.payload.findByID({
      collection: 'otter-scanners',
      depth: 0,
      id,
      overrideAccess: false,
      req,
    })
    await requireHuman(req, scanner.site, true)
    const update = await activeUpdateFor(req, String(scanner.id))
    if (update)
      await setUpdateStatus(
        req,
        update,
        'failed',
        'Scanner credentials were revoked before the update completed.',
      )
    const activeID = relationshipID(scanner.currentRun)
    if (activeID)
      await req.payload.update({
        collection: 'otter-runs',
        id: String(activeID),
        overrideAccess: true,
        req,
        data: {
          status: 'cancelled',
          completedAt: new Date().toISOString(),
          message: 'Scanner credential revoked.',
        },
      })
    await req.payload.update({
      collection: 'otter-scanners',
      context: { otterScannerUpdate: true },
      id,
      overrideAccess: true,
      req,
      data: {
        enabled: false,
        enrollmentTokenHash: null,
        enrollmentExpiresAt: null,
        credentialHash: null,
        credentialExpiresAt: null,
        passiveBatchId: null,
        passiveBatchDigest: null,
        passiveBatchReceivedAt: null,
        passiveAppliedAt: null,
        currentRun: null,
        currentUpdate: null,
      },
    })
  })
  return json({ revoked: true })
}

export const reenrollOtterScanner: Endpoint['handler'] = async (req) => {
  await humanOrigin(req)
  const controllerUrl = await publicControllerURL(req)
  const id = String(req.routeParams?.id || '')
  const token = newToken()
  const expiresAt = new Date(Date.now() + 15 * 60_000).toISOString()
  await inTransaction(req, async () => {
    const scanner = await req.payload.findByID({
      collection: 'otter-scanners',
      depth: 0,
      id,
      overrideAccess: false,
      req,
    })
    await requireHuman(req, scanner.site, true)
    await assertSiteAllowsImports(scanner.site, req)
    const update = await activeUpdateFor(req, String(scanner.id))
    if (update)
      await setUpdateStatus(
        req,
        update,
        'failed',
        'Scanner was re-enrolled before the update completed.',
      )
    const activeID = relationshipID(scanner.currentRun)
    if (activeID)
      await req.payload.update({
        collection: 'otter-runs',
        id: String(activeID),
        overrideAccess: true,
        req,
        data: {
          status: 'cancelled',
          completedAt: new Date().toISOString(),
          message: 'Scanner re-enrolled.',
        },
      })
    await req.payload.update({
      collection: 'otter-scanners',
      context: { otterScannerUpdate: true },
      id,
      overrideAccess: true,
      req,
      data: {
        enabled: true,
        currentRun: null,
        currentUpdate: null,
        enrollmentTokenHash: tokenDigest(token),
        enrollmentExpiresAt: expiresAt,
        enrolledAt: null,
        lastSeenAt: null,
        credentialHash: null,
        credentialExpiresAt: null,
        passiveBatchId: null,
        passiveBatchDigest: null,
        passiveBatchReceivedAt: null,
        passiveAppliedAt: null,
      },
    })
  })
  return json({ controllerUrl, enrollmentToken: token, expiresAt })
}

export const passiveStatus: Endpoint['handler'] = async (req) => {
  const scanner = await scannerDocument(req)
  const raw = await body(req, MAX_PASSIVE_STATUS_BYTES)
  const result = await receivePassiveStatus(req, scanner, raw)
  return json(result.body, result.status)
}

const human = { security: [{ PayloadToken: [] }] }
const scanner = { security: [{ OtterMachine: [] }] }
const idParam = { name: 'id', in: 'path', required: true, schema: { type: 'string' } }

export const otterEndpoints: Endpoint[] = [
  {
    path: '/otter/v1/overview',
    method: 'get',
    handler: otterOverview,
    custom: {
      openapi: {
        summary: 'Read Otter management overview',
        description:
          'Human Otter Config capability. Aggregated scanners, runs, profiles, and readable/writable sites for the management UI; credential values are never included.',
        ...human,
        responses: {
          '200': {
            description: 'Overview {controllerUrl,runs,scanners,profiles,sites,writableSites}',
          },
        },
      },
    },
  },
  {
    path: '/otter/v1/updates/releases',
    method: 'get',
    handler: listOtterReleases,
    custom: {
      openapi: {
        summary: 'List signed Otter releases',
        description:
          'Human Otter Config capability. Releases available for scanner updates (max 500).',
        ...human,
        responses: { '200': { description: '{releases:[{id,version,target,filesize}]}' } },
      },
    },
  },
  {
    path: '/otter/v1/updates',
    method: 'post',
    handler: queueOtterUpdates,
    custom: {
      openapi: {
        summary: 'Queue scanner updates',
        description:
          'Human Otter Config capability with same-origin browser check. Queues a signed release version for 1-100 scanners; scanners without a matching release, not enrolled, already current, or without site write access are skipped with a reason.',
        ...human,
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['version', 'scannerIDs'],
                properties: {
                  version: { type: 'string', maxLength: 64 },
                  scannerIDs: {
                    type: 'array',
                    minItems: 1,
                    maxItems: 100,
                    items: { type: 'string' },
                  },
                },
              },
            },
          },
        },
        responses: {
          '202': {
            description: '{queued:[{id,scannerID,name}],skipped:[{scannerID,name?,reason}]}',
          },
          '400': { description: 'Invalid version or scannerIDs' },
        },
      },
    },
  },
  {
    path: '/otter/v1/updates/:id/binary',
    method: 'get',
    handler: downloadOtterUpdate,
    custom: {
      openapi: {
        summary: 'Download an assigned Otter update',
        description:
          'Machine credential of the owning scanner only, while the update is active. The file digest and size are re-verified before streaming.',
        ...scanner,
        parameters: [{ ...idParam, description: 'Update ID' }],
        responses: {
          '200': {
            description: 'application/octet-stream executable',
            content: {
              'application/octet-stream': { schema: { type: 'string', format: 'binary' } },
            },
          },
          '404': { description: 'Update not assigned to this scanner or no longer active' },
          '500': { description: 'Size or digest mismatch (update marked failed)' },
        },
      },
    },
  },
  {
    path: '/otter/v1/updates/:id/status',
    method: 'post',
    handler: reportOtterUpdate,
    custom: {
      openapi: {
        summary: 'Report Otter update progress',
        description:
          'Machine credential of the owning scanner. Strict transitions downloading to verified to installing; failed requires a reason enum; repeated verified/installing reports are idempotent.',
        ...scanner,
        parameters: [{ ...idParam, description: 'Update ID' }],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['status'],
                properties: {
                  status: {
                    type: 'string',
                    enum: ['verified', 'installing', 'failed', 'rolled-back'],
                  },
                  reason: {
                    type: 'string',
                    enum: [
                      'downloadFailed',
                      'signatureRejected',
                      'installationFailed',
                      'startupFailed',
                    ],
                    description: 'Required when status is failed',
                  },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: '{id,status}' },
          '400': { description: 'Invalid status or missing failure reason' },
          '404': { description: 'Update not assigned to this scanner' },
          '409': { description: 'Illegal status transition' },
        },
      },
    },
  },
  {
    path: '/otter/v1/scanners/:id',
    method: 'get',
    handler: getOtterScanner,
    custom: {
      openapi: {
        summary: 'Read one Otter scanner',
        description:
          'Human Otter Config capability plus read access to the scanner site. Returns inventory reported by the scanner (computer name, adapters, version, build target, OS version, current update).',
        ...human,
        parameters: [{ ...idParam, description: 'Scanner ID' }],
        responses: {
          '200': { description: 'Scanner inventory object' },
          '404': { description: 'Scanner not found or site not readable' },
        },
      },
    },
  },
  {
    path: '/otter/v1/scanners',
    method: 'post',
    handler: createOtterScanner,
    custom: {
      openapi: {
        summary: 'Create a scanner and enrollment token',
        description:
          'Human Otter Config capability with same-origin browser check and write access to the scanner site. Creates the scanner and issues a single-use enrollment token valid 15 minutes. Requires a configured public controller URL (HTTPS except loopback).',
        ...human,
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['name', 'site'],
                properties: {
                  name: { type: 'string', minLength: 1, maxLength: 120 },
                  site: {
                    type: 'string',
                    description: 'Exact site ID; the site must allow imports',
                  },
                },
              },
            },
          },
        },
        responses: {
          '201': {
            description: '{controllerUrl,enrollmentToken,expiresAt,scanner:{id,name,site}}',
          },
          '400': { description: 'Invalid name or site' },
          '503': { description: 'Public controller URL not configured' },
        },
      },
    },
  },
  {
    path: '/otter/v1/scanners/:id/revoke',
    method: 'post',
    handler: revokeOtterScanner,
    custom: {
      openapi: {
        summary: 'Revoke an Otter scanner',
        description:
          'Human Otter Config capability with same-origin browser check and site write access. Fails the active update, cancels the current run, and clears credential, enrollment, and passive state.',
        ...human,
        parameters: [{ ...idParam, description: 'Scanner ID' }],
        responses: { '200': { description: '{revoked:true}' } },
      },
    },
  },
  {
    path: '/otter/v1/scanners/:id/reenroll',
    method: 'post',
    handler: reenrollOtterScanner,
    custom: {
      openapi: {
        summary: 'Re-enroll an Otter scanner',
        description:
          'Human Otter Config capability with same-origin browser check and site write access; the site must allow imports. Resets the scanner to unenrolled and issues a new 15-minute enrollment token.',
        ...human,
        parameters: [{ ...idParam, description: 'Scanner ID' }],
        responses: { '200': { description: '{controllerUrl,enrollmentToken,expiresAt}' } },
      },
    },
  },
  {
    path: '/otter/v1/enroll',
    method: 'post',
    handler: enrollOtter,
    custom: {
      openapi: {
        summary: 'Enroll a scanner (enrollment token)',
        description:
          'First contact: the single-use enrollment token (at least 40 characters) is sent in the JSON body, together with the scanner report (version, build target, OS version, capabilities, interfaces, computer name, at most 32 network adapters). Atomically claimed; issues a machine credential valid 365 days. Body up to 64 KiB.',
        security: [],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['token'],
                properties: {
                  token: {
                    type: 'string',
                    minLength: 40,
                    description: 'Single-use enrollment token',
                  },
                  version: { type: 'string', maxLength: 64 },
                  buildTarget: { type: 'string' },
                  osVersion: { type: 'string', maxLength: 256 },
                  computerName: { type: 'string', maxLength: 256 },
                  networkAdapters: { type: 'array', maxItems: 32, items: { type: 'object' } },
                },
              },
            },
          },
        },
        responses: {
          '201': {
            description:
              '{credential,credentialExpiresAt,scanner:{id,name,site}}; the credential is shown once',
          },
          '400': { description: 'Invalid scanner report' },
          '401': { description: 'Invalid, expired, or already used enrollment token' },
          '409': { description: 'Token consumed concurrently' },
        },
      },
    },
  },
  {
    path: '/otter/v1/poll',
    method: 'post',
    handler: pollOtter,
    custom: {
      openapi: {
        summary: 'Poll for work (scanner heartbeat)',
        description:
          'Machine credential. Sends the bounded scanner report (lastSeenAt is written at most once per minute) and atomically receives at most one assignment: a run with its configuration snapshot and decrypted profile credentials under a 30-minute lease, a pending update, a cancellation, passive-discovery idle policy, or idle with retryAfterSeconds 30. Due schedule occurrences are created transactionally during polling.',
        ...scanner,
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                description:
                  'Scanner report: version, buildTarget, osVersion, capabilities, interfaces, computerName, networkAdapters (bounded)',
              },
            },
          },
        },
        responses: {
          '200': {
            description:
              "{action:'run'|'update'|'cancel'|'idle', ...}; run includes {id,configuration,credentials,leaseExpiresAt,uploadPath:'/api/asset-imports'}",
          },
          '400': { description: 'Invalid scanner report' },
        },
      },
    },
  },
  {
    path: '/otter/v1/passive-status',
    method: 'post',
    handler: passiveStatus,
    custom: {
      openapi: {
        summary: 'Report a passive-discovery batch',
        description:
          'Machine credential. Versioned passive-v1 report (batchId, configurationId, policy generation, interface, window, at most 500 senders, body up to 256,000 bytes) or the final acknowledgement. The payload contract is authoritative in otter_management.md (Passive discovery) and the canonical passive-status schema. A queued report returns 202, an applied or duplicate report 200, ID reuse with different content 409, and a second pending batch 429.',
        ...scanner,
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: [
                  'version',
                  'batchId',
                  'configurationId',
                  'generation',
                  'interface',
                  'from',
                  'to',
                  'senders',
                ],
                properties: {
                  version: { type: 'integer', enum: [1] },
                  batchId: { type: 'string', format: 'uuid' },
                  configurationId: { type: 'string' },
                  generation: { type: 'string' },
                  senders: { type: 'array', maxItems: 500, items: { type: 'object' } },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: 'Report applied or duplicate ({queued:false,...})' },
          '202': { description: 'Report queued for application ({queued:true,status:"accepted"})' },
          '400': { description: 'Validation failed' },
          '403': {
            description:
              'No current passive policy for this scanner (PASSIVE_NOT_AUTHORIZED) or policy mismatch',
          },
          '409': { description: 'Batch ID reused with different content' },
          '429': { description: 'A previous batch is still pending' },
        },
      },
    },
  },
  {
    path: '/otter/v1/credentials/rotate',
    method: 'post',
    handler: rotateOtterCredential,
    custom: {
      openapi: {
        summary: 'Rotate the scanner machine credential',
        description:
          'Machine credential. Replaces the credential hash immediately (the old credential stops working) and returns the new credential with a 365-day expiry, shown once.',
        ...scanner,
        responses: { '200': { description: '{credential,credentialExpiresAt}' } },
      },
    },
  },
  {
    path: '/otter/v1/profiles/:id/credentials',
    method: 'get',
    handler: getOtterCredentials,
    custom: {
      openapi: {
        summary: 'Read profile credential state',
        description:
          'Human Otter Config capability plus read access to the profile site. Returns redacted credential metadata (type, username/context, revision); secret values are never returned.',
        ...human,
        parameters: [{ ...idParam, description: 'Otter configuration (profile) ID' }],
        responses: { '200': { description: '{credentialsConfigured,revision,entries}' } },
      },
    },
  },
  {
    path: '/otter/v1/profiles/:id/credentials',
    method: 'post',
    handler: saveOtterCredentials,
    custom: {
      openapi: {
        summary: 'Set profile SNMP, OPC UA, and Micro-Otter credentials',
        description:
          'Human Otter Config capability with same-origin browser check and site write access. Adds, replaces, removes, or clears encrypted profile credentials under optimistic revision control (stale revision 409). Credentials are encrypted at rest and never returned; body up to 256 KiB.',
        ...human,
        parameters: [{ ...idParam, description: 'Otter configuration (profile) ID' }],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['revision', 'action'],
                properties: {
                  revision: {
                    type: 'string',
                    description: 'Revision from the credential state read',
                  },
                  action: { type: 'string', enum: ['add', 'replace', 'remove', 'clear'] },
                  id: { type: 'string' },
                  credentials: { type: 'array', items: { type: 'object' } },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: 'Updated credential state (no secret values)' },
          '400': { description: 'Invalid credential entry' },
          '409': { description: 'Stale revision or duplicate entry' },
        },
      },
    },
  },
  {
    path: '/otter/v1/runs',
    method: 'post',
    handler: runOtterNow,
    custom: {
      openapi: {
        summary: 'Queue a manual scanner run',
        description:
          'Human Otter Config capability with same-origin browser check and write access to the scanner site. Snapshots configuration, encrypted credentials, and import overrides for the run. At most 20 queued runs per scanner.',
        ...human,
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['scannerID', 'profileID'],
                properties: {
                  scannerID: { type: 'string' },
                  profileID: {
                    type: 'string',
                    description: 'Otter configuration ID of the same scanner and site',
                  },
                },
              },
            },
          },
        },
        responses: {
          '201': { description: '{id,status:"queued"}' },
          '400': {
            description:
              'Profile does not belong to the scanner/site, scanner version too old for a disabled protocol option, scanner lacks required self-report or micro-otter-v1 capability, or Micro-Otter authentication credentials are missing',
          },
          '409': { description: 'Scanner disabled' },
          '429': { description: '20 queued runs reached' },
        },
      },
    },
  },
  {
    path: '/otter/v1/runs/:id/cancel',
    method: 'post',
    handler: cancelOtterRun,
    custom: {
      openapi: {
        summary: 'Cancel a queued scanner run',
        description:
          'Human Otter Config capability with same-origin browser check and site write access. Queued runs are cancelled; assigned or running runs become cancel-requested and the scanner learns of it on its next poll. Note: no current UI or scanner client calls this endpoint.',
        ...human,
        parameters: [{ ...idParam, description: 'Run ID' }],
        responses: {
          '200': {
            description: '{status} (cancelled, cancel-requested, or unchanged terminal status)',
          },
        },
      },
    },
  },
  {
    path: '/otter/v1/runs/:id/start',
    method: 'post',
    handler: startOtterRun,
    custom: {
      openapi: {
        summary: 'Start an assigned scanner run',
        description:
          'Machine credential of the run owner with a current lease. Marks the run running and grants a 30-minute lease; idempotent when already running.',
        ...scanner,
        parameters: [{ ...idParam, description: 'Run ID' }],
        responses: {
          '200': { description: "{status:'running',scanner}" },
          '409': {
            description: 'Run is not assigned/running, lease expired, or the site blocks imports',
          },
        },
      },
    },
  },
  {
    path: '/otter/v1/runs/:id/heartbeat',
    method: 'post',
    handler: heartbeatOtterRun,
    custom: {
      openapi: {
        summary: 'Heartbeat a running scanner run',
        description:
          'Machine credential of the run owner with a current lease. Renews the 30-minute lease and reports progress 0-100; a blocked-import site cancels the run instead.',
        ...scanner,
        parameters: [{ ...idParam, description: 'Run ID' }],
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: { progress: { type: 'integer', minimum: 0, maximum: 100 } },
              },
            },
          },
        },
        responses: {
          '200': { description: '{cancelRequested,leaseExpiresAt}' },
          '400': { description: 'Invalid progress' },
          '409': { description: 'Run no longer active or lease expired' },
        },
      },
    },
  },
  {
    path: '/otter/v1/runs/:id/finish',
    method: 'post',
    handler: finishOtterRun,
    custom: {
      openapi: {
        summary: 'Finish a scanner run',
        description:
          'Machine credential of the run owner with a current lease. Reports the terminal outcome; a failed run without a message receives an explicit missing-details fallback. Terminal reports are idempotent. importID, when sent, must belong to this scanner and run.',
        ...scanner,
        parameters: [{ ...idParam, description: 'Run ID' }],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                required: ['status'],
                properties: {
                  status: { type: 'string', enum: ['completed', 'partial', 'failed', 'cancelled'] },
                  message: { type: 'string', maxLength: 4000 },
                  importID: { type: 'string' },
                },
              },
            },
          },
        },
        responses: {
          '200': { description: '{status}' },
          '400': { description: 'Invalid status, message, or importID' },
          '409': { description: 'Lease expired' },
        },
      },
    },
  },
  {
    path: '/otter/v1/scanners/:id/internal-micro-otter-credentials',
    method: 'get',
    handler: getInternalMicroOtterCredentials,
    custom: {
      openapi: {
        summary: 'Read internal Micro-Otter password configuration state',
        description:
          'Human Otter Config capability with site read access. Returns {configured} without ever returning the stored password.',
        ...human,
        parameters: [{ ...idParam, description: 'Scanner ID' }],
        responses: {
          '200': { description: '{configured: boolean}' },
        },
      },
    },
  },
  {
    path: '/otter/v1/scanners/:id/internal-micro-otter-credentials',
    method: 'post',
    handler: setInternalMicroOtterCredentials,
    custom: {
      openapi: {
        summary: 'Set or clear the encrypted internal Micro-Otter password',
        description:
          'Human Otter Config capability with same-origin browser check and site write access. Encrypts and stores (or clears) the write-only password pushed to this scanner’s embedded Micro-Otter agent.',
        ...human,
        parameters: [{ ...idParam, description: 'Scanner ID' }],
        responses: {
          '200': { description: '{configured: boolean}' },
          '400': { description: 'Invalid password' },
        },
      },
    },
  },
  {
    path: '/otter/v1/scanners/:id/micro-otter-client-cert',
    method: 'post',
    handler: requestMicroOtterClientCert,
    custom: {
      openapi: {
        summary: 'Request scanner-generated ML-DSA-65 Micro-Otter client certificates',
        description:
          'Human Otter Config capability with same-origin browser check and site write access. Instructs a scanner advertising micro-otter-client-cert-v1 to generate (or regenerate) its own ML-DSA-65 client CA and client certificate locally on its next poll. Private keys never leave the scanner.',
        ...human,
        parameters: [{ ...idParam, description: 'Scanner ID' }],
        requestBody: {
          required: false,
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  action: { type: 'string', enum: ['ensure', 'regenerate'] },
                },
              },
            },
          },
        },
        responses: {
          '202': { description: '{microOtterClientCert: {...}}' },
          '400': { description: 'Invalid action or scanner lacks capability' },
        },
      },
    },
  },
]
