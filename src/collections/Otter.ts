import {
  APIError,
  type Access,
  type CollectionAfterChangeHook,
  type CollectionBeforeChangeHook,
  type CollectionBeforeOperationHook,
  type CollectionBeforeDeleteHook,
  type CollectionConfig,
  type CollectionBeforeValidateHook,
} from 'payload'
import crypto from 'node:crypto'
import path from 'node:path'
import { getAuthorization, relationshipID } from '../access/authorization'
import {
  encryptOtterCredentials,
  requireCustomSelfReportCapability,
  requireOtterConfigAccess,
  validateInternalMicroOtterConfig,
  validateOtterConfiguration,
} from '../otter/security'
import { validateScheduleInput } from '../otter/scheduling'
import { activeRunStatuses } from '../otter/runLease'
import { userSuppliedAssetFields } from '../domain/assetFields'
import { sanitizeCustomFieldValues } from './AssetFields'
import { assertSiteAllowsImports, filterImportSites } from '../application/importSites'
import { adminOnly } from '../access/authorization'
import { unpackOtterRelease, verifyOtterRelease } from '../otter/releases'
import { otterReleaseControl, refreshOtterReleases } from '../otter/releaseSync'

const canReadOtter: Access = async ({ req }) => {
  if (req.context.otterScannerID) return false
  const authorization = await getAuthorization(req)
  if (!authorization.canConfigureOtter) return false
  return authorization.isAdmin ? true : { site: { in: authorization.readableSiteIDs } }
}

const canWriteOtter: Access = async ({ req }) => {
  if (req.context.otterScannerID) return false
  const authorization = await getAuthorization(req)
  if (!authorization.canConfigureOtter) return false
  return authorization.isAdmin ? true : { site: { in: authorization.writableSiteIDs } }
}

const canCreateOtter: Access = async ({ data, req }) => {
  if (req.context.otterScannerID) return false
  const authorization = await getAuthorization(req)
  if (!authorization.canConfigureOtter) return false
  if (authorization.isAdmin) return true
  if (!data) return authorization.writableSiteIDs.length > 0
  const siteID = relationshipID(data.site)
  return Boolean(siteID && authorization.writableSiteIDs.includes(String(siteID)))
}

const internal = { create: () => false, read: () => false, update: () => false }
const serverReadOnly = { create: () => false, update: () => false }

const prepareReleaseUpload: CollectionBeforeOperationHook = async ({ args, operation, req }) => {
  if (operation !== 'create' || !req.file?.data) return args
  const binary = await unpackOtterRelease(req.file.data)
  if (binary !== req.file.data) req.file.name = 'otserver-otter'
  req.file.data = binary
  req.file.size = binary.length
  if (binary.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46])))
    req.file.mimetype = 'application/x-elf'
  else if (binary.subarray(0, 2).toString('ascii') === 'MZ')
    req.file.mimetype = 'application/x-msdownload'
  return args
}

const verifyReleaseUpload: CollectionBeforeValidateHook = async ({ data, operation, req }) => {
  if (operation !== 'create') throw new APIError('Otter releases are immutable.', 409)
  if (!data || !req.file?.data) throw new APIError('Upload an Otter executable.', 400)
  Object.assign(data, await verifyOtterRelease(req.file.data))
  return data
}

const rejectReleaseMutation: CollectionBeforeChangeHook = ({ operation }) => {
  if (operation !== 'create') throw new APIError('Otter releases are immutable.', 409)
}

const updateStatuses = [
  'queued',
  'downloading',
  'verified',
  'installing',
  'completed',
  'failed',
  'rolled-back',
] as const
const activeOtterUpdateStatuses = ['queued', 'downloading', 'verified', 'installing'] as const

const protectOtterUpdate: CollectionBeforeChangeHook = ({ req }) => {
  if (req.context.otterUpdateWrite !== true)
    throw new APIError('Otter update records are managed by the controller.', 403)
}

const validateScannerSettings: CollectionBeforeChangeHook = async ({
  data,
  originalDoc,
  operation,
  req,
}) => {
  if (
    operation === 'create' ||
    (Object.hasOwn(data, 'site') &&
      String(relationshipID(data.site)) !== String(relationshipID(originalDoc?.site)))
  )
    await assertSiteAllowsImports(data.site ?? originalDoc?.site, req)
  if (!req.user || req.context.otterScannerUpdate) return data
  if (Object.hasOwn(data, 'profile') || Object.hasOwn(data, 'network'))
    throw new APIError('Scan settings must be changed in Otter configurations.', 400)
  if (Object.hasOwn(data, 'internalMicroOtter') && data.internalMicroOtter !== undefined) {
    const raw =
      data.internalMicroOtter &&
      typeof data.internalMicroOtter === 'object' &&
      !Array.isArray(data.internalMicroOtter)
        ? { ...(data.internalMicroOtter as Record<string, unknown>) }
        : data.internalMicroOtter
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      if (raw.clientCaPem === null || raw.clientCaPem === '') delete raw.clientCaPem
      for (const key of [
        'port',
        'listenAddresses',
        'allowedNetworks',
        'authMode',
        'username',
        'sections',
        'excludeFields',
      ]) {
        if (raw[key] === null || raw[key] === undefined) delete raw[key]
      }
    }
    data.internalMicroOtter = validateInternalMicroOtterConfig(raw)
  }
  return data
}

const scheduleProfile = async (
  data: Record<string, unknown>,
  req: Parameters<CollectionBeforeChangeHook>[0]['req'],
  checkSelfReport = false,
) => {
  const profileID = relationshipID(data.profile)
  if (!profileID) throw new APIError('Select an Otter configuration.', 400)
  const profile = await req.payload.findByID({
    collection: 'otter-profiles',
    depth: 0,
    id: String(profileID),
    overrideAccess: false,
    req,
  })
  const siteID = relationshipID(profile.site)
  const scannerID = relationshipID(profile.scanner)
  if (!siteID || !scannerID)
    throw new APIError('The configuration must have a scanner and site.', 400)
  await requireOtterConfigAccess(req, siteID, true)
  const scanner = await req.payload.findByID({
    collection: 'otter-scanners',
    depth: 0,
    id: String(scannerID),
    overrideAccess: true,
    req,
  })
  if (String(relationshipID(scanner.site)) !== String(siteID))
    throw new APIError('Scanner and configuration must belong to the same site.', 400)
  if (checkSelfReport && profile.configuration)
    requireCustomSelfReportCapability(profile.configuration, scanner.capabilities)
  return { site: siteID, scanner: scannerID }
}

const canCreateSchedule: Access = async ({ data, req }) => {
  // Payload evaluates create access without submitted form data when rendering
  // the create view. Defer profile-specific checks until the form is submitted.
  if (!relationshipID(data?.profile)) return canCreateOtter({ req })
  const scope = await scheduleProfile(data, req)
  return canCreateOtter({ data: { ...data, ...scope }, req })
}

const validateProfile: CollectionBeforeChangeHook = async ({
  data,
  operation,
  originalDoc,
  req,
}) => {
  if (req.context.otterSchedulerUpdate || req.context.otterCredentialWrite) return data
  const siteID = relationshipID(Object.hasOwn(data, 'site') ? data.site : originalDoc?.site)
  const scannerID = relationshipID(
    Object.hasOwn(data, 'scanner') ? data.scanner : originalDoc?.scanner,
  )
  if (!siteID || !scannerID) throw new APIError('Select a site and scanner.', 400)
  await requireOtterConfigAccess(req, siteID, true)
  if (operation === 'create' || String(siteID) !== String(relationshipID(originalDoc?.site)))
    await assertSiteAllowsImports(siteID, req)
  const scanner = await req.payload.findByID({
    collection: 'otter-scanners',
    depth: 0,
    id: String(scannerID),
    overrideAccess: true,
    req,
  })
  if (String(relationshipID(scanner.site)) !== String(siteID))
    throw new APIError('The scanner must be bound to the selected site.', 400)

  const configuration = Object.hasOwn(data, 'configuration')
    ? data.configuration
    : originalDoc?.configuration
  const passiveOptions =
    configuration && typeof configuration === 'object' && !Array.isArray(configuration)
      ? (configuration as Record<string, unknown>)
      : {}
  const passiveIdle = passiveOptions.passiveIdle === true
  const passiveEnabled = passiveOptions.passiveEnabled === true
  if (passiveIdle && passiveEnabled) {
    const designated = await req.payload.count({
      collection: 'otter-profiles',
      overrideAccess: true,
      req,
      where: {
        and: [
          { scanner: { equals: scannerID } },
          { site: { equals: siteID } },
          { 'configuration.passiveEnabled': { equals: true } },
          { 'configuration.passiveIdle': { equals: true } },
          ...(originalDoc?.id ? [{ id: { not_equals: originalDoc.id } }] : []),
        ],
      },
    })
    if (designated.totalDocs > 0)
      throw new APIError(
        'Only one passive-enabled configuration per scanner and site may be designated for passive capture.',
        409,
      )
  }

  const normalizedConfiguration =
    configuration && typeof configuration === 'object' && !Array.isArray(configuration)
      ? { ...configuration }
      : configuration
  if (normalizedConfiguration && typeof normalizedConfiguration === 'object') {
    for (const key of ['interface', 'sourceMac', 'microOtterCaPem'])
      if (
        normalizedConfiguration[key] === null ||
        normalizedConfiguration[key] === undefined ||
        normalizedConfiguration[key] === ''
      )
        delete normalizedConfiguration[key]
    for (const key of [
      'melsecEndpoints',
      'microOtterPort',
      'microOtterAuthMode',
      'microOtterTargets',
      'microOtterTimeoutSeconds',
      'microOtterPinnedFingerprints',
      'selfReportConfig',
    ])
      if (normalizedConfiguration[key] === null || normalizedConfiguration[key] === undefined)
        delete normalizedConfiguration[key]
    if (
      normalizedConfiguration.selfReportConfig &&
      typeof normalizedConfiguration.selfReportConfig === 'object' &&
      !Array.isArray(normalizedConfiguration.selfReportConfig)
    ) {
      const sr = { ...(normalizedConfiguration.selfReportConfig as Record<string, unknown>) }
      if (sr.excludeFields === null || sr.excludeFields === undefined) delete sr.excludeFields
      if (sr.sections === null || sr.sections === undefined) delete sr.sections
      normalizedConfiguration.selfReportConfig = sr
    }
  }
  data.configuration = validateOtterConfiguration(normalizedConfiguration)
  requireCustomSelfReportCapability(data.configuration, scanner.capabilities)
  // After the initial default, credentials change only through the write-only endpoint.
  const previous =
    operation === 'update' && originalDoc?.id
      ? await req.payload.findByID({
          collection: 'otter-profiles',
          depth: 0,
          id: originalDoc.id,
          overrideAccess: true,
          req,
        })
      : undefined
  data.encryptedCredentials =
    operation === 'create'
      ? encryptOtterCredentials({ snmp: [{ version: '2c', community: 'public' }] })
      : previous?.encryptedCredentials || undefined
  data.credentialsConfigured = Boolean(data.encryptedCredentials)
  return data
}

const validateSchedule: CollectionBeforeChangeHook = async ({
  data,
  operation,
  originalDoc,
  req,
}) => {
  if (req.context.otterSchedulerUpdate) return data
  const merged = { ...originalDoc, ...data } as Record<string, unknown>
  const scope = await scheduleProfile(merged, req, Boolean(merged.enabled))
  Object.assign(data, scope)
  Object.assign(merged, scope)
  if (operation === 'create' || merged.enabled) await assertSiteAllowsImports(scope.site, req)
  if (operation === 'create') {
    const schedules = await req.payload.count({
      collection: 'otter-schedules',
      overrideAccess: true,
      req,
      where: { scanner: { equals: relationshipID(merged.scanner) } },
    })
    if (schedules.totalDocs >= 50)
      throw new APIError('A scanner can have at most 50 schedules.', 400)
  }
  if (!merged.enabled) {
    data.nextRunAt = null
    return data
  }
  data.nextRunAt = validateScheduleInput({
    cron: typeof merged.cron === 'string' ? merged.cron : undefined,
    intervalMinutes:
      typeof merged.intervalMinutes === 'number' ? merged.intervalMinutes : undefined,
    runAt: typeof merged.runAt === 'string' ? merged.runAt : undefined,
    scheduleType: merged.scheduleType as 'once' | 'interval' | 'cron',
    timezone: typeof merged.timezone === 'string' ? merged.timezone : 'UTC',
  })
  data.lastRunAt = operation === 'create' ? null : originalDoc?.lastRunAt
  return data
}

const ensureScannerMicroOtterClientCert: CollectionAfterChangeHook = async ({ doc, req }) => {
  if (req.context.otterCredentialWrite) return doc
  const config =
    doc?.configuration && typeof doc.configuration === 'object' && !Array.isArray(doc.configuration)
      ? (doc.configuration as Record<string, unknown>)
      : null
  if (config?.microOtter !== true || config.microOtterAuthMode !== 'mtls_pq') return doc
  const scannerID = relationshipID(doc.scanner)
  if (!scannerID) return doc
  const scanner = await req.payload
    .findByID({
      collection: 'otter-scanners',
      depth: 0,
      id: String(scannerID),
      overrideAccess: true,
      req,
    })
    .catch(() => null)
  if (!scanner) return doc
  const capabilities = Array.isArray(scanner.capabilities) ? scanner.capabilities : []
  if (!capabilities.includes('micro-otter-client-cert-v1')) return doc
  const alreadyReady = scanner.microOtterClientCertStatus === 'ready'
  const pending = Boolean(
    scanner.microOtterClientCertRequestId &&
    scanner.microOtterClientCertRequestId !== scanner.microOtterClientCertFulfilledRequestId,
  )
  if (alreadyReady || pending) return doc
  await req.payload.update({
    collection: 'otter-scanners',
    context: { otterScannerUpdate: true },
    id: scanner.id,
    overrideAccess: true,
    req,
    data: {
      microOtterClientCertRequestId: crypto.randomUUID(),
      microOtterClientCertRequestAction: 'ensure',
      microOtterClientCertStatus: 'pending',
      microOtterClientCertError: null,
    },
  })
  return doc
}

const preventDeletingScheduledOtterProfile: CollectionBeforeDeleteHook = async ({ id, req }) => {
  const schedules = await req.payload.count({
    collection: 'otter-schedules',
    overrideAccess: true,
    req,
    where: { profile: { equals: id } },
  })
  if (schedules.totalDocs > 0)
    throw new APIError('Delete schedules that use this configuration before deleting it.', 409)
}

const preventDeletingOtterScannerWithDependents: CollectionBeforeDeleteHook = async ({
  id,
  req,
}) => {
  const profiles = await req.payload.count({
    collection: 'otter-profiles',
    overrideAccess: true,
    req,
    where: { scanner: { equals: id } },
  })
  const schedules = await req.payload.count({
    collection: 'otter-schedules',
    overrideAccess: true,
    req,
    where: { scanner: { equals: id } },
  })
  if (profiles.totalDocs > 0 || schedules.totalDocs > 0)
    throw new APIError(
      'Delete this scanner’s configurations and schedules before deleting it.',
      409,
    )

  const runs = await req.payload.count({
    collection: 'otter-runs',
    overrideAccess: true,
    req,
    where: {
      and: [{ scanner: { equals: id } }, { status: { in: ['queued', ...activeRunStatuses] } }],
    },
  })
  if (runs.totalDocs > 0)
    throw new APIError(
      'Cancel or finish this scanner’s queued and active runs before deleting it.',
      409,
    )

  const updates = await req.payload.count({
    collection: 'otter-updates',
    overrideAccess: true,
    req,
    where: {
      and: [{ scanner: { equals: id } }, { status: { in: [...activeOtterUpdateStatuses] } }],
    },
  })
  if (updates.totalDocs > 0)
    throw new APIError('Finish or fail this scanner’s active update before deleting it.', 409)
}

export const OtterScanners: CollectionConfig = {
  slug: 'otter-scanners',
  labels: { singular: 'Otter scanner', plural: 'Otter scanners' },
  access: {
    create: () => false,
    delete: canWriteOtter,
    read: canReadOtter,
    update: canWriteOtter,
  },
  admin: {
    components: {
      beforeList: ['@/components/OtterEnrollment'],
      views: {
        list: { Component: '@/components/OtterScannerListView' },
      },
    },
    defaultColumns: [
      'name',
      'site',
      'computerName',
      'enabled',
      'version',
      'osVersion',
      'currentUpdate',
      'passiveStatus',
      'lastSeenAt',
    ],
    description: 'Enrolled Otter scanner agents and their bound sites.',
    group: 'Otter',
    useAsTitle: 'name',
  },
  defaultSort: 'name',
  disableBulkEdit: true,
  fields: [
    { name: 'name', type: 'text', required: true, maxLength: 120 },
    {
      name: 'site',
      type: 'relationship',
      filterOptions: filterImportSites('otter-scanners'),
      index: true,
      maxDepth: 0,
      relationTo: 'sites',
      required: true,
      access: { create: () => false, update: () => false },
    },
    {
      name: 'scannerActions',
      type: 'ui',
      admin: { components: { Field: '@/components/OtterScannerActions' } },
    },
    {
      name: 'enabled',
      type: 'checkbox',
      defaultValue: true,
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    { name: 'enrolledAt', type: 'date', access: serverReadOnly, admin: { readOnly: true } },
    { name: 'lastSeenAt', type: 'date', access: serverReadOnly, admin: { readOnly: true } },
    {
      name: 'passiveStatus',
      type: 'select',
      access: serverReadOnly,
      admin: { readOnly: true },
      options: [
        { label: 'Disabled', value: 'disabled' },
        { label: 'Listening', value: 'listening' },
        { label: 'Partial coverage', value: 'partial' },
        { label: 'Capture unavailable', value: 'captureUnavailable' },
        { label: 'Adapter unavailable', value: 'adapterUnavailable' },
        { label: 'Policy rejected', value: 'policyRejected' },
      ],
    },
    {
      name: 'passiveDropped',
      type: 'number',
      access: serverReadOnly,
      admin: { readOnly: true },
      label: 'Passive observations dropped',
    },
    { name: 'version', type: 'text', access: serverReadOnly, admin: { readOnly: true } },
    {
      name: 'osVersion',
      type: 'text',
      label: 'OS version',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    { name: 'buildTarget', type: 'text', access: serverReadOnly, admin: { readOnly: true } },
    { name: 'binaryDigest', type: 'text', access: serverReadOnly, admin: { readOnly: true } },
    { name: 'capabilities', type: 'json', access: serverReadOnly, admin: { readOnly: true } },
    { name: 'interfaces', type: 'json', access: serverReadOnly, admin: { readOnly: true } },
    { name: 'computerName', type: 'text', access: serverReadOnly, admin: { readOnly: true } },
    {
      name: 'inventoryReportedAt',
      type: 'date',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    {
      name: 'networkAdapters',
      type: 'array',
      access: serverReadOnly,
      admin: { readOnly: true },
      maxRows: 32,
      fields: [
        { name: 'name', type: 'text', required: true },
        { name: 'friendlyName', type: 'text', required: true },
        { name: 'description', type: 'text', required: true },
        { name: 'macAddress', type: 'text' },
        { name: 'ipAddresses', type: 'text', hasMany: true, maxRows: 16 },
      ],
    },
    {
      name: 'currentRun',
      type: 'relationship',
      relationTo: 'otter-runs',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    {
      name: 'currentUpdate',
      type: 'relationship',
      relationTo: 'otter-updates',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    { name: 'enrollmentTokenHash', type: 'text', access: internal, admin: { hidden: true } },
    { name: 'enrollmentExpiresAt', type: 'date', access: internal, admin: { hidden: true } },
    { name: 'credentialHash', type: 'text', access: internal, admin: { hidden: true } },
    { name: 'credentialExpiresAt', type: 'date', access: internal, admin: { hidden: true } },
    { name: 'passiveBatchId', type: 'text', access: internal, admin: { hidden: true } },
    { name: 'passiveBatchDigest', type: 'text', access: internal, admin: { hidden: true } },
    { name: 'passiveBatchReceivedAt', type: 'date', access: internal, admin: { hidden: true } },
    { name: 'passiveAppliedAt', type: 'date', access: internal, admin: { hidden: true } },
    {
      name: 'passiveUnresolved',
      type: 'json',
      access: serverReadOnly,
      admin: {
        description:
          'Senders and segments seen in passive reports that do not resolve to a known asset.',
        readOnly: true,
      },
    },
    {
      name: 'internalMicroOtter',
      type: 'group',
      label: 'Internal Micro-Otter agent',
      admin: {
        description:
          'Configure Otter’s embedded PQ-TLS 1.3 Micro-Otter inventory server. Requires a scanner advertising the internal-micro-otter-v1 capability.',
      },
      fields: [
        {
          name: 'enabled',
          type: 'checkbox',
          defaultValue: false,
          label: 'Enable internal Micro-Otter PQ-TLS agent',
        },
        {
          name: 'port',
          type: 'number',
          defaultValue: 7984,
          min: 1,
          max: 65535,
          label: 'Listen port',
        },
        {
          name: 'listenAddresses',
          type: 'text',
          hasMany: true,
          defaultValue: ['0.0.0.0'],
          maxRows: 16,
          label: 'Listen addresses',
          admin: {
            description: 'IPv4 or IPv6 addresses to bind (default 0.0.0.0).',
          },
        },
        {
          name: 'allowedNetworks',
          type: 'text',
          hasMany: true,
          defaultValue: ['127.0.0.0/8'],
          maxRows: 64,
          label: 'Allowed client networks (CIDR)',
          admin: {
            description: 'CIDR ranges allowed to connect to the embedded Micro-Otter server.',
          },
        },
        {
          name: 'authMode',
          type: 'select',
          defaultValue: 'password',
          label: 'Authentication mode',
          options: [
            { label: 'Password (HTTP Basic over PQ-TLS, recommended)', value: 'password' },
            { label: 'Mutual PQ-TLS (ML-DSA-65 client certificate)', value: 'mtls_pq' },
            { label: 'None (Low Security — not recommended)', value: 'none' },
          ],
        },
        {
          name: 'username',
          type: 'text',
          defaultValue: 'otter',
          maxLength: 128,
          label: 'Username (for password mode)',
        },
        {
          name: 'clientCaPem',
          type: 'textarea',
          maxLength: 65_536,
          label: 'Client CA certificate (PEM, for Mutual PQ-TLS)',
        },
        {
          name: 'sections',
          type: 'group',
          label: 'Collected inventory sections',
          fields: [
            { name: 'identity', type: 'checkbox', defaultValue: true, label: 'Identity' },
            { name: 'hardware', type: 'checkbox', defaultValue: true, label: 'Hardware' },
            { name: 'os', type: 'checkbox', defaultValue: true, label: 'Operating system' },
            { name: 'network', type: 'checkbox', defaultValue: true, label: 'Network' },
            { name: 'software', type: 'checkbox', defaultValue: true, label: 'Software' },
            { name: 'security', type: 'checkbox', defaultValue: true, label: 'Security posture' },
          ],
        },
        {
          name: 'excludeFields',
          type: 'text',
          hasMany: true,
          maxRows: 128,
          label: 'Exclude fields (dot-paths)',
          admin: {
            description: 'Optional dot-delimited inventory paths to redact from responses.',
          },
        },
      ],
    },
    {
      name: 'internalMicroOtterPasswordField',
      type: 'ui',
      admin: { components: { Field: '@/components/OtterInternalMicroOtterPasswordField' } },
    },
    {
      name: 'internalMicroOtterPasswordConfigured',
      type: 'checkbox',
      label: 'Internal Micro-Otter password configured',
      defaultValue: false,
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    {
      name: 'internalMicroOtterEncryptedPassword',
      type: 'text',
      maxLength: 16_384,
      access: internal,
      admin: { hidden: true },
    },
    {
      name: 'internalMicroOtterStatus',
      type: 'select',
      label: 'Internal Micro-Otter status',
      access: serverReadOnly,
      admin: { readOnly: true },
      options: [
        { label: 'Disabled', value: 'disabled' },
        { label: 'Running', value: 'running' },
        { label: 'Error', value: 'error' },
      ],
    },
    {
      name: 'internalMicroOtterFingerprint',
      type: 'text',
      label: 'Internal Micro-Otter certificate SHA-256',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    {
      name: 'internalMicroOtterError',
      type: 'text',
      label: 'Internal Micro-Otter status message',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    {
      name: 'internalMicroOtterPolicyRevision',
      type: 'text',
      label: 'Applied internal Micro-Otter policy revision',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    {
      name: 'internalMicroOtterPolicyExpiresAt',
      type: 'date',
      label: 'Internal Micro-Otter policy lease expires at',
      access: serverReadOnly,
      admin: { readOnly: true, date: { pickerAppearance: 'dayAndTime' } },
    },
    {
      name: 'internalMicroOtterPolicyStale',
      type: 'checkbox',
      label: 'Scanner reported stale internal Micro-Otter policy',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    {
      name: 'microOtterClientCertField',
      type: 'ui',
      admin: { components: { Field: '@/components/OtterMicroOtterClientCertField' } },
    },
    {
      name: 'microOtterClientCertStatus',
      type: 'select',
      label: 'Micro-Otter mTLS client certificate status',
      defaultValue: 'uninitialized',
      access: serverReadOnly,
      admin: { readOnly: true },
      options: [
        { label: 'Not initialized', value: 'uninitialized' },
        { label: 'Pending generation', value: 'pending' },
        { label: 'Ready', value: 'ready' },
        { label: 'Error', value: 'error' },
      ],
    },
    {
      name: 'microOtterClientCaPem',
      type: 'textarea',
      maxLength: 65_536,
      label: 'Micro-Otter client CA certificate (PEM)',
      access: serverReadOnly,
      admin: { readOnly: true, hidden: true },
    },
    {
      name: 'microOtterClientCertPem',
      type: 'textarea',
      maxLength: 65_536,
      label: 'Micro-Otter client certificate (PEM)',
      access: serverReadOnly,
      admin: { readOnly: true, hidden: true },
    },
    {
      name: 'microOtterClientCaFingerprint',
      type: 'text',
      label: 'Micro-Otter client CA SHA-256',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    {
      name: 'microOtterClientCertFingerprint',
      type: 'text',
      label: 'Micro-Otter client certificate SHA-256',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    {
      name: 'microOtterClientCertExpiresAt',
      type: 'date',
      label: 'Micro-Otter client certificate expires at',
      access: serverReadOnly,
      admin: { readOnly: true, date: { pickerAppearance: 'dayAndTime' } },
    },
    {
      name: 'microOtterClientCertError',
      type: 'text',
      label: 'Micro-Otter client certificate error',
      access: serverReadOnly,
      admin: { readOnly: true },
    },
    {
      name: 'microOtterClientCertRequestId',
      type: 'text',
      maxLength: 128,
      access: internal,
      admin: { hidden: true },
    },
    {
      name: 'microOtterClientCertRequestAction',
      type: 'select',
      access: internal,
      admin: { hidden: true },
      options: [
        { label: 'Ensure', value: 'ensure' },
        { label: 'Regenerate', value: 'regenerate' },
      ],
    },
    {
      name: 'microOtterClientCertFulfilledRequestId',
      type: 'text',
      maxLength: 128,
      access: internal,
      admin: { hidden: true },
    },
  ],
  indexes: [{ fields: ['site', 'enabled'] }],
  hooks: {
    beforeChange: [validateScannerSettings],
    beforeDelete: [preventDeletingOtterScannerWithDependents],
  },
  lockDocuments: false,
}

export const OtterReleases: CollectionConfig = {
  slug: 'otter-releases',
  labels: { singular: 'Otter release', plural: 'Otter releases' },
  access: { create: adminOnly, delete: () => false, read: adminOnly, update: () => false },
  endpoints: [
    {
      path: '/control',
      method: 'get',
      handler: otterReleaseControl,
      custom: {
        openapi: {
          summary: 'Read Otter release sync status',
          description:
            'Administrator-only status of the daily GitHub release import: enablement, last check/sync, version, error, and active job.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': {
              description:
                'Release sync status {enabled,lastCheckedAt,lastSyncedAt,version,error,active,processing}',
            },
            '403': { description: 'Administrator access required' },
          },
        },
      },
    },
    {
      path: '/refresh',
      method: 'post',
      handler: refreshOtterReleases,
      custom: {
        openapi: {
          summary: 'Queue an Otter release import',
          description:
            'Administrator-only. Queues the fenced otter-release-sync-v1 maintenance job (deduplicated while one is pending). Importing releases never assigns scanner updates.',
          security: [{ PayloadToken: [] }],
          responses: {
            '202': { description: 'Job queued ({jobID})' },
            '403': { description: 'Administrator access required' },
            '409': { description: 'A release sync is already pending' },
          },
        },
      },
    },
  ],
  admin: {
    components: { beforeList: ['@/components/OtterReleaseActions'] },
    defaultColumns: ['version', 'target', 'filesize', 'createdAt'],
    description:
      'Upload a signed executable or an official Linux .tar.gz release for managed scanner updates.',
    group: 'Otter',
    useAsTitle: 'version',
  },
  fields: [
    { name: 'version', type: 'text', required: true, admin: { readOnly: true } },
    { name: 'target', type: 'text', required: true, admin: { readOnly: true } },
    { name: 'binaryDigest', type: 'text', required: true, admin: { readOnly: true } },
    { name: 'filesize', type: 'number', required: true, admin: { readOnly: true } },
  ],
  hooks: {
    beforeOperation: [prepareReleaseUpload],
    beforeValidate: [verifyReleaseUpload],
    beforeChange: [rejectReleaseMutation],
  },
  indexes: [{ fields: ['target', 'version'], unique: true }],
  lockDocuments: false,
  upload: {
    staticDir: path.resolve(
      process.env.OTSERVER_TEST_UPLOAD_DIR || 'import-files',
      'otter-releases',
    ),
    mimeTypes: [
      'application/octet-stream',
      'application/x-elf',
      'application/x-executable',
      'application/x-pie-executable',
      'application/x-sharedlib',
      'application/x-msdownload',
      'application/x-msdos-program',
      'application/gzip',
      'application/x-gzip',
    ],
    pasteURL: false,
  },
}

export const OtterUpdates: CollectionConfig = {
  slug: 'otter-updates',
  labels: { singular: 'Otter update', plural: 'Otter updates' },
  access: { create: () => false, delete: () => false, read: canReadOtter, update: () => false },
  admin: {
    defaultColumns: ['name', 'site', 'status', 'previousVersion', 'targetVersion', 'completedAt'],
    description: 'Audited manual update assignments and per-scanner outcomes.',
    group: 'Otter',
    useAsTitle: 'name',
  },
  fields: [
    { name: 'name', type: 'text', required: true },
    { name: 'site', type: 'relationship', relationTo: 'sites', required: true, index: true },
    {
      name: 'scanner',
      type: 'relationship',
      relationTo: 'otter-scanners',
      required: true,
      index: true,
    },
    { name: 'release', type: 'relationship', relationTo: 'otter-releases', required: true },
    { name: 'target', type: 'text', required: true },
    { name: 'targetVersion', type: 'text', required: true },
    { name: 'binaryDigest', type: 'text', required: true },
    { name: 'binarySize', type: 'number', required: true },
    { name: 'previousVersion', type: 'text' },
    { name: 'status', type: 'select', options: [...updateStatuses], required: true, index: true },
    { name: 'message', type: 'textarea', maxLength: 1000 },
    { name: 'startedAt', type: 'date' },
    { name: 'completedAt', type: 'date' },
  ],
  hooks: { beforeChange: [protectOtterUpdate] },
  indexes: [{ fields: ['scanner', 'status', 'createdAt'] }],
  lockDocuments: false,
}

export const OtterProfiles: CollectionConfig = {
  slug: 'otter-profiles',
  labels: { singular: 'Otter configuration', plural: 'Otter configurations' },
  access: {
    create: canCreateOtter,
    delete: canWriteOtter,
    read: canReadOtter,
    update: canWriteOtter,
  },
  admin: {
    defaultColumns: ['name', 'scanner', 'site', 'credentialsConfigured', 'updatedAt'],
    description:
      'Central Otter settings. SNMP, OPC UA, and Micro-Otter credentials are encrypted and write-only.',
    group: 'Otter',
    useAsTitle: 'name',
  },
  defaultSort: 'name',
  disableBulkEdit: true,
  fields: [
    { name: 'name', type: 'text', required: true },
    {
      name: 'site',
      type: 'relationship',
      filterOptions: filterImportSites('otter-profiles'),
      index: true,
      maxDepth: 0,
      relationTo: 'sites',
      required: true,
    },
    {
      name: 'scanner',
      type: 'relationship',
      filterOptions: async ({ req }) => {
        const auth = await getAuthorization(req)
        return auth.isAdmin ? true : { site: { in: auth.writableSiteIDs } }
      },
      index: true,
      maxDepth: 0,
      relationTo: 'otter-scanners',
      required: true,
    },
    {
      name: 'configuration',
      type: 'group',
      admin: {
        description:
          'Managed scan options. Site, controller URL, output path, and API credentials are managed by OTserver.',
      },
      fields: [
        {
          type: 'tabs',
          tabs: [
            {
              label: 'General',
              description: 'Scan targets, capture interface, and idle passive discovery.',
              fields: [
                {
                  name: 'targets',
                  type: 'text',
                  hasMany: true,
                  maxRows: 1024,
                  minRows: 1,
                  required: true,
                  admin: {
                    description:
                      'IPv4 addresses or CIDR ranges; maximum 65,536 addresses per scan.',
                  },
                },
                {
                  name: 'interface',
                  type: 'text',
                  admin: {
                    components: { Field: '@/components/OtterInterfaceField' },
                    description:
                      'Select a reported adapter or enter its technical name. The scanner requires an explicit choice when multiple adapters are available.',
                  },
                },
                {
                  name: 'sourceMac',
                  label: 'Source MAC address',
                  type: 'text',
                  admin: {
                    description:
                      'Optional expected sender MAC. Otter refreshes and uses the selected adapter’s actual MAC at scan start.',
                  },
                },
                {
                  name: 'passiveEnabled',
                  type: 'checkbox',
                  defaultValue: true,
                  label: 'Passive discovery',
                  admin: {
                    description:
                      'Permit idle passive capture between managed scans when this configuration is the scanner’s active passive policy.',
                  },
                },
                {
                  name: 'reportMinutes',
                  type: 'number',
                  defaultValue: 60,
                  min: 1,
                  max: 1440,
                  label: 'Report interval (minutes)',
                  admin: {
                    description:
                      'Minutes between passive status reports while idle, from 1 to 1,440.',
                  },
                },
                {
                  name: 'passiveIdle',
                  type: 'checkbox',
                  label: 'Designate for passive capture',
                  admin: {
                    description:
                      'Resolve this configuration for idle passive capture when several passive-enabled configurations share the scanner and site.',
                  },
                },
              ],
            },
            {
              label: 'Protocols & Features',
              description:
                'Disable default discovery protocols or activate optional scan features.',
              fields: [
                {
                  type: 'collapsible',
                  label: 'Disable protocols',
                  admin: { initCollapsed: false },
                  fields: [
                    {
                      name: 'noProtocols',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable native IP protocols',
                      admin: {
                        description:
                          'Disables S7, EtherNet/IP, Modbus TCP, MELSEC, BACnet, FINS, Fox, DNP3, DPWS / WS-Discovery, IEC 61850, mDNS / DNS-SD, NetBIOS, SMB, RPC, and OPC UA. ARP, PROFINET, SNMP, LLDP, and CDP are controlled separately.',
                      },
                    },
                    {
                      name: 'noArp',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable ARP discovery',
                    },
                    {
                      name: 'noProfinet',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable PROFINET discovery',
                    },
                    {
                      name: 'disablePnEpm',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable PROFINET PNIO record reads',
                      admin: {
                        description:
                          'Skips EPM discovery and PNIO record reads while keeping DCP enabled.',
                      },
                    },
                    {
                      name: 'noS7',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable Siemens S7',
                    },
                    {
                      name: 'noEnip',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable EtherNet/IP',
                    },
                    {
                      name: 'noIoLink',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable IO-Link device discovery',
                    },
                    {
                      name: 'noBacnet',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable BACnet',
                    },
                    {
                      name: 'noFins',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable Omron FINS',
                    },
                    {
                      name: 'noFox',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable Niagara Fox',
                    },
                    {
                      name: 'noDnp3',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable DNP3',
                    },
                    {
                      name: 'noDpws',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable DPWS / WS-Discovery',
                      admin: {
                        description:
                          'Disables active read-only WS-Discovery (UDP/3702) and DPWS metadata exchange.',
                      },
                    },
                    {
                      name: 'noIec61850',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable IEC 61850',
                    },
                    {
                      name: 'noMdns',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable mDNS / DNS-SD',
                      admin: {
                        description:
                          'Disables read-only link-local mDNS and DNS-SD service, protocol, and TXT metadata discovery on UDP/5353.',
                      },
                    },
                    {
                      name: 'noModbusTcp',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable Modbus TCP',
                      admin: {
                        description:
                          'Disables safe read-only Modbus TCP FC 0x2B/0x0E and FC 0x11 device identification on TCP/502.',
                      },
                    },
                    {
                      name: 'noMelsec',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable MELSEC',
                      admin: {
                        description:
                          'Disables all MELSEC probing, including target discovery and explicitly configured endpoints, without clearing the saved endpoint list.',
                      },
                    },
                    {
                      name: 'noNetbios',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable NetBIOS',
                    },
                    {
                      name: 'noSmb',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable SMB fingerprinting',
                    },
                    {
                      name: 'noRpc',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable RPC fingerprinting',
                    },
                    {
                      name: 'noHttp',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable HTTP/HTTPS',
                    },
                    {
                      name: 'noAds',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable Beckhoff ADS',
                    },
                    {
                      name: 'noOpcua',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable OPC UA',
                    },
                    {
                      name: 'noSnmp',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable SNMP',
                    },
                    {
                      name: 'noLldp',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable LLDP',
                    },
                    {
                      name: 'noCdp',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Disable CDP',
                    },
                  ],
                },
                {
                  type: 'collapsible',
                  label: 'Activate features',
                  admin: { initCollapsed: false },
                  fields: [
                    {
                      name: 'allowDcpSource',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Use PROFINET DCP-reported addresses as scan sources',
                    },
                    {
                      name: 'selfReport',
                      type: 'checkbox',
                      defaultValue: false,
                      label: 'Include scanner host (self-report)',
                      admin: {
                        description:
                          'Report the local scanner host’s own operating system, hardware, software, security posture, and network details as a high-quality self-report observation. Requires a scanner supporting self-report-v1 or self-report-v2.',
                      },
                    },
                  ],
                },
              ],
            },
            {
              label: 'Protocol Configuration',
              description:
                'Configure protocol-specific ports, endpoints, NetIDs, and self-report collector options.',
              fields: [
                {
                  type: 'collapsible',
                  label: 'Beckhoff ADS',
                  admin: { initCollapsed: true },
                  fields: [
                    {
                      name: 'adsSourceNetId',
                      label: 'ADS source NetID',
                      type: 'text',
                      admin: {
                        description:
                          'Optional six-octet AMS NetID. Leave empty to derive it from the selected adapter.',
                      },
                    },
                    {
                      name: 'adsTargetNetIds',
                      label: 'ADS target NetIDs',
                      type: 'json',
                      defaultValue: {},
                      admin: {
                        description:
                          'Map target IPv4 addresses to AMS NetIDs when UDP ServerInfo discovery is unavailable.',
                      },
                    },
                    {
                      name: 'adsPorts',
                      label: 'ADS AMS ports',
                      type: 'number',
                      hasMany: true,
                      defaultValue: [],
                      maxRows: 8,
                      min: 1,
                      max: 65535,
                      admin: {
                        description:
                          'Logical AMS ports to query. Leave empty to use the Otter defaults; these are not TCP ports.',
                      },
                    },
                  ],
                },
                {
                  type: 'collapsible',
                  label: 'MELSEC',
                  admin: { initCollapsed: true },
                  fields: [
                    {
                      name: 'melsecEndpoints',
                      type: 'json',
                      defaultValue: [],
                      label: 'MELSEC endpoints',
                      admin: {
                        description:
                          'Optional JSON array of explicit tcp://IPv4:PORT or udp://IPv4:PORT endpoints. Explicit endpoints replace the default candidate ports for their target. At most 32, one per IPv4 address, within configured targets.',
                      },
                    },
                  ],
                },
                {
                  type: 'collapsible',
                  label: 'OPC UA',
                  admin: { initCollapsed: true },
                  fields: [
                    {
                      name: 'opcuaPorts',
                      label: 'OPC UA ports',
                      type: 'number',
                      hasMany: true,
                      defaultValue: [],
                      maxRows: 64,
                      min: 1,
                      max: 65535,
                      admin: {
                        description:
                          'OPC UA ports to probe. Leave empty to use Otter defaults: 4840, 4841, and 48400.',
                      },
                    },
                  ],
                },
                {
                  type: 'collapsible',
                  label: 'Self-report (Internal Micro-Otter collector)',
                  admin: { initCollapsed: true },
                  fields: [
                    {
                      name: 'selfReportConfig',
                      type: 'group',
                      label: 'Self-report collector settings',
                      admin: {
                        description:
                          'Choose which inventory sections Otter’s embedded Micro-Otter collector gathers when Self-report is activated.',
                      },
                      fields: [
                        {
                          name: 'sections',
                          type: 'group',
                          label: 'Collected sections',
                          fields: [
                            {
                              name: 'identity',
                              type: 'checkbox',
                              defaultValue: true,
                              label: 'Identity',
                            },
                            {
                              name: 'hardware',
                              type: 'checkbox',
                              defaultValue: true,
                              label: 'Hardware',
                            },
                            {
                              name: 'os',
                              type: 'checkbox',
                              defaultValue: true,
                              label: 'Operating system',
                            },
                            {
                              name: 'network',
                              type: 'checkbox',
                              defaultValue: true,
                              label: 'Network',
                            },
                            {
                              name: 'software',
                              type: 'checkbox',
                              defaultValue: true,
                              label: 'Software',
                            },
                            {
                              name: 'security',
                              type: 'checkbox',
                              defaultValue: true,
                              label: 'Security posture',
                            },
                          ],
                        },
                        {
                          name: 'excludeFields',
                          type: 'text',
                          hasMany: true,
                          maxRows: 128,
                          label: 'Exclude fields (dot-paths)',
                          admin: {
                            description:
                              'Optional dot-delimited inventory paths to redact from self-report output.',
                          },
                        },
                      ],
                    },
                  ],
                },
              ],
            },
            {
              label: 'Micro-Otter',
              description: 'Read-only host inventory from remote Micro-Otter agents.',
              fields: [
                {
                  name: 'microOtter',
                  type: 'checkbox',
                  defaultValue: false,
                  label: 'Query Micro-Otter agents',
                  admin: {
                    description: 'Requires a scanner that supports micro-otter-v1.',
                  },
                },
                {
                  name: 'microOtterAuthMode',
                  type: 'select',
                  defaultValue: 'auto',
                  label: 'Authentication mode',
                  options: [
                    { label: 'Auto', value: 'auto' },
                    { label: 'None (no client credentials)', value: 'none' },
                    { label: 'Password (HTTP Basic over PQ-TLS)', value: 'password' },
                    { label: 'Mutual PQ-TLS (ML-DSA-65 client certificate)', value: 'mtls_pq' },
                  ],
                  admin: {
                    description:
                      'Auto checks what each agent requires. It connects without credentials when the agent allows it, or tries matching entries from the Credentials tab until one works.',
                  },
                },
                {
                  name: 'microOtterCapabilityStatus',
                  type: 'ui',
                  admin: { components: { Field: '@/components/OtterMicroOtterNotice' } },
                },
                {
                  name: 'microOtterTargets',
                  type: 'text',
                  hasMany: true,
                  maxRows: 1024,
                  label: 'Micro-Otter target scope',
                  admin: {
                    description:
                      'Optional IPv4 addresses or CIDR ranges. Leave empty to use the scan targets on the General tab.',
                  },
                },
                {
                  name: 'microOtterPort',
                  type: 'number',
                  defaultValue: 7984,
                  min: 1,
                  max: 65535,
                  label: 'Micro-Otter port',
                  admin: { description: 'TCP port for Micro-Otter HTTPS queries (default 7984).' },
                },
                {
                  name: 'microOtterTimeoutSeconds',
                  type: 'number',
                  defaultValue: 10,
                  min: 1,
                  max: 120,
                  label: 'Micro-Otter timeout (seconds)',
                  admin: {
                    description:
                      'Per-host HTTPS request timeout in seconds, from 1 to 120 (default 10).',
                  },
                },
                {
                  name: 'microOtterCaPem',
                  type: 'textarea',
                  maxLength: 65_536,
                  label: 'Micro-Otter CA certificate (PEM)',
                  admin: {
                    description:
                      'Optional PEM-encoded ML-DSA-65 CA bundle for server verification.',
                  },
                },
                {
                  name: 'microOtterPinnedFingerprints',
                  type: 'json',
                  defaultValue: {},
                  label: 'Micro-Otter pinned SHA-256 fingerprints',
                  admin: {
                    description:
                      'Optional map of IPv4 addresses (or "*" as a fallback) to 64-character hex SHA-256 leaf certificate fingerprints (colons optional).',
                  },
                },
              ],
            },
            {
              label: 'Credentials',
              fields: [
                {
                  name: 'credentialSettings',
                  type: 'ui',
                  admin: { components: { Field: '@/components/OtterCredentialsField' } },
                },
              ],
            },
          ],
        },
      ],
      required: true,
    },
    {
      name: 'managedSettings',
      type: 'ui',
      label: 'Managed settings',
      admin: { components: { Field: '@/components/OtterManagedSettingsField' } },
    },
    {
      name: 'assetOverrides',
      type: 'group',
      label: 'Apply to imported assets',
      admin: {
        description:
          'Optional human-quality overrides, applied to every imported asset. Saved with each run.',
      },
      fields: userSuppliedAssetFields.map(({ label, name, placeholder }) => ({
        name,
        label,
        type: 'text' as const,
        admin: {
          placeholder,
          ...(name === 'assetOwner'
            ? { components: { Field: '@/components/AssetOwnerField' } }
            : {}),
        },
      })),
    },
    {
      name: 'customFieldOverrides',
      type: 'json',
      label: 'Custom field overrides',
      admin: { components: { Field: '@/components/CustomAssetFields' } },
    },
    {
      name: 'runActions',
      type: 'ui',
      admin: { components: { Field: '@/components/OtterScannerActions' } },
    },
    {
      name: 'credentialsConfigured',
      type: 'checkbox',
      admin: { readOnly: true },
      defaultValue: false,
    },
    {
      name: 'encryptedCredentials',
      type: 'text',
      maxLength: 524_288,
      access: internal,
      admin: { hidden: true },
    },
  ],
  hooks: {
    beforeChange: [validateProfile, sanitizeCustomFieldValues],
    afterChange: [ensureScannerMicroOtterClientCert],
    beforeDelete: [preventDeletingScheduledOtterProfile],
  },
  indexes: [{ fields: ['scanner', 'site'] }],
  lockDocuments: false,
}

export const OtterSchedules: CollectionConfig = {
  slug: 'otter-schedules',
  labels: { singular: 'Otter schedule', plural: 'Otter schedules' },
  access: {
    create: canCreateSchedule,
    delete: canWriteOtter,
    read: canReadOtter,
    update: canWriteOtter,
  },
  admin: {
    defaultColumns: ['name', 'scanner', 'scheduleType', 'timezone', 'enabled', 'nextRunAt'],
    description:
      'Select an Otter configuration; its site, scanner, scan options, and import overrides are used automatically. Offline schedules coalesce to their latest due run.',
    group: 'Otter',
    useAsTitle: 'name',
  },
  defaultSort: 'nextRunAt',
  disableBulkEdit: true,
  fields: [
    { name: 'name', type: 'text', required: true },
    {
      name: 'site',
      type: 'relationship',
      filterOptions: filterImportSites('otter-schedules'),
      index: true,
      maxDepth: 0,
      relationTo: 'sites',
      required: true,
      admin: { hidden: true },
    },
    {
      name: 'scanner',
      type: 'relationship',
      relationTo: 'otter-scanners',
      required: true,
      index: true,
      admin: { hidden: true },
    },
    {
      name: 'profile',
      label: 'Otter configuration',
      type: 'relationship',
      relationTo: 'otter-profiles',
      required: true,
      filterOptions: async ({ req }) => {
        if (req.context.otterSchedulerUpdate) return true
        const auth = await getAuthorization(req)
        return auth.isAdmin ? true : { site: { in: auth.writableSiteIDs } }
      },
    },
    {
      name: 'scheduleType',
      type: 'select',
      options: [
        { label: 'Run once', value: 'once' },
        { label: 'Repeat every interval', value: 'interval' },
        { label: 'Calendar schedule (cron)', value: 'cron' },
      ],
      required: true,
    },
    {
      name: 'runAt',
      type: 'date',
      admin: { condition: (_, siblingData) => siblingData?.scheduleType === 'once' },
    },
    {
      name: 'intervalMinutes',
      type: 'number',
      min: 5,
      max: 10_080,
      admin: { condition: (_, siblingData) => siblingData?.scheduleType === 'interval' },
    },
    {
      name: 'cron',
      type: 'text',
      admin: {
        condition: (_, siblingData) => siblingData?.scheduleType === 'cron',
        description: 'Five fields: minute hour day-of-month month day-of-week.',
        placeholder: '0 2 * * 1-5',
      },
    },
    {
      name: 'timezone',
      label: 'Time zone',
      type: 'text',
      defaultValue: 'UTC',
      admin: { description: 'IANA time zone, for example Europe/Berlin.' },
      required: true,
    },
    { name: 'enabled', type: 'checkbox', defaultValue: true },
    { name: 'nextRunAt', type: 'date', access: serverReadOnly, admin: { readOnly: true } },
    { name: 'lastRunAt', type: 'date', access: serverReadOnly, admin: { readOnly: true } },
  ],
  hooks: { beforeChange: [validateSchedule] },
  indexes: [{ fields: ['scanner', 'enabled', 'nextRunAt'] }],
  lockDocuments: false,
}

export const OtterRuns: CollectionConfig = {
  slug: 'otter-runs',
  labels: { singular: 'Otter run', plural: 'Otter runs' },
  access: {
    create: () => false,
    delete: () => false,
    read: canReadOtter,
    update: () => false,
  },
  admin: {
    defaultColumns: [
      'name',
      'site',
      'scanner',
      'status',
      'message',
      'scheduledFor',
      'startedAt',
      'completedAt',
    ],
    description: 'Immutable scan assignments and outcomes.',
    group: 'Otter',
    useAsTitle: 'name',
  },
  defaultSort: '-createdAt',
  disableBulkDelete: true,
  disableBulkEdit: true,
  fields: [
    { name: 'name', type: 'text', required: true },
    { name: 'site', type: 'relationship', relationTo: 'sites', required: true, index: true },
    {
      name: 'scanner',
      type: 'relationship',
      relationTo: 'otter-scanners',
      required: true,
      index: true,
    },
    {
      name: 'profile',
      label: 'Otter configuration',
      type: 'relationship',
      relationTo: 'otter-profiles',
    },
    { name: 'schedule', type: 'relationship', relationTo: 'otter-schedules' },
    { name: 'scheduleOccurrenceKey', type: 'text', access: internal, admin: { hidden: true } },
    {
      name: 'status',
      type: 'select',
      options: [
        'queued',
        'assigned',
        'running',
        'completed',
        'partial',
        'failed',
        'cancel-requested',
        'cancelled',
        'expired',
      ],
      required: true,
      index: true,
    },
    { name: 'scheduledFor', type: 'date', index: true },
    { name: 'assignedAt', type: 'date' },
    { name: 'leaseExpiresAt', type: 'date' },
    { name: 'startedAt', type: 'date' },
    { name: 'completedAt', type: 'date' },
    { name: 'progress', type: 'number', min: 0, max: 100 },
    { name: 'message', type: 'textarea', maxLength: 4000 },
    { name: 'import', type: 'relationship', relationTo: 'asset-imports' },
    { name: 'configSnapshot', type: 'json', access: internal, admin: { hidden: true } },
    { name: 'importOverridesSnapshot', type: 'json', access: internal, admin: { hidden: true } },
    {
      name: 'encryptedCredentialsSnapshot',
      type: 'text',
      access: internal,
      admin: { hidden: true },
    },
  ],
  indexes: [{ fields: ['scanner', 'status', 'createdAt'] }],
  lockDocuments: false,
}

export const OtterPassiveFacts: CollectionConfig = {
  slug: 'otter-passive-facts',
  labels: { singular: 'Otter passive fact', plural: 'Otter passive facts' },
  access: { create: () => false, delete: () => false, read: canReadOtter, update: () => false },
  admin: {
    description: 'Port and advertisement evidence captured between managed scans.',
    group: 'Otter',
    hidden: true,
    useAsTitle: 'senderMac',
  },
  fields: [
    {
      name: 'site',
      type: 'relationship',
      relationTo: 'sites',
      required: true,
      index: true,
      maxDepth: 0,
    },
    {
      name: 'scanner',
      type: 'relationship',
      relationTo: 'otter-scanners',
      required: true,
      index: true,
      maxDepth: 0,
    },
    {
      name: 'configuration',
      type: 'relationship',
      relationTo: 'otter-profiles',
      maxDepth: 0,
    },
    { name: 'senderMac', type: 'text', required: true },
    { name: 'segment', type: 'text', required: true },
    { name: 'interface', type: 'text' },
    {
      name: 'protocol',
      type: 'select',
      options: ['lldp', 'cdp', 'profinet-dcp'],
      required: true,
    },
    { name: 'chassisId', type: 'text' },
    { name: 'portId', type: 'text' },
    {
      name: 'facts',
      type: 'json',
      admin: { description: 'Protocol-reported attributes retained as opaque evidence.' },
    },
    { name: 'withdrawn', type: 'checkbox', defaultValue: false },
    { name: 'firstSeen', type: 'date' },
    { name: 'lastSeen', type: 'date' },
    { name: 'factKey', type: 'text', access: internal, admin: { hidden: true } },
  ],
  indexes: [{ fields: ['scanner', 'lastSeen'] }, { fields: ['factKey'], unique: true }],
  lockDocuments: false,
}

export const otterReadAccess = canReadOtter
export const otterWriteAccess = canWriteOtter
export const otterCreateAccess = canCreateOtter
