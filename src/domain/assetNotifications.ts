export const ASSET_NOTIFICATION_FIELD_OPTIONS = [
  { label: 'Name', value: 'name' },
  { label: 'Description', value: 'description' },
  { label: 'Site', value: 'site' },
  { label: 'Asset class', value: 'assetClass' },
  { label: 'Status', value: 'status' },
  { label: 'Lifecycle', value: 'lifecycle' },
  { label: 'Physical kind', value: 'physicalKind' },
  { label: 'Baselined', value: 'baselined' },
  { label: 'Merged into', value: 'mergedInto' },
  { label: 'Replaced by', value: 'replacedBy' },
  { label: 'Slot capacity', value: 'slotCapacity' },
  { label: 'Purdue levels', value: 'purdueLevels' },
  { label: 'Asset owner', value: 'assetOwner' },
  { label: 'Physical location', value: 'location' },
  { label: 'Manual tags', value: 'manualTags' },
  { label: 'Automatic tags', value: 'automaticTags' },
  { label: 'Notes', value: 'notes' },
  { label: 'IP address', value: 'ipAddress' },
  { label: 'MAC address', value: 'macAddress' },
  { label: 'Network mask', value: 'networkMask' },
  { label: 'Gateway address', value: 'gatewayAddress' },
  { label: 'Hostname', value: 'hostname' },
  { label: 'Protocols', value: 'protocols' },
  { label: 'Network adapter manufacturer', value: 'networkAdapterVendor' },
  { label: 'Vendor / manufacturer', value: 'vendor' },
  { label: 'Model', value: 'model' },
  { label: 'Serial number', value: 'serialNumber' },
  { label: 'Catalog / part number', value: 'catalogNumber' },
  { label: 'Reported part number', value: 'partNumber' },
  { label: 'Reported order number', value: 'orderNumber' },
  { label: 'Reported product family', value: 'productFamily' },
  { label: 'Firmware version', value: 'firmwareVersion' },
  { label: 'Hardware version', value: 'hardwareVersion' },
  { label: 'Reported software version', value: 'softwareVersion' },
  { label: 'Reported version component', value: 'versionComponent' },
  { label: 'Operating system', value: 'operatingSystem' },
  { label: 'Operating system version', value: 'operatingSystemVersion' },
  { label: 'Operating system vendor', value: 'operatingSystemVendor' },
  { label: 'OS detection confidence (%)', value: 'osAccuracy' },
  { label: 'Open vulnerability findings', value: 'vulnerabilityCount' },
  { label: 'Potential vulnerability matches', value: 'potentialVulnerabilityCount' },
  { label: 'Last seen', value: 'lastSeen' },
  { label: 'Import source', value: 'importSource' },
  { label: 'Source version', value: 'sourceVersion' },
  { label: 'Last imported', value: 'lastImportedAt' },
  { label: 'Organization asset number', value: 'assetNumber' },
  { label: 'Supported communication protocols', value: 'supportedProtocols' },
  { label: 'Device logging', value: 'deviceLogging' },
  { label: 'Expected device accounts', value: 'deviceAccounts' },
  { label: 'Backup frequency / type', value: 'backupDetails' },
  { label: 'Known-good image reference', value: 'baselineImage' },
  { label: 'Distributor', value: 'distributor' },
  { label: 'Hypervisor', value: 'hypervisor' },
  { label: 'Location within hypervisor', value: 'hypervisorLocation' },
  { label: 'Antivirus / endpoint protection', value: 'endpointProtection' },
  { label: 'Date of manufacture', value: 'manufacturedAt' },
  { label: 'Local time zone', value: 'localTimeZone' },
  { label: 'Network monitoring', value: 'networkMonitoring' },
  { label: 'Primary communication method', value: 'communicationMethod' },
  { label: 'Time source', value: 'timeSource' },
  { label: 'Inventory reviewed on', value: 'inventoryReviewedAt' },
  { label: 'Inventory reviewer', value: 'inventoryReviewedBy' },
  { label: 'Next inventory review due', value: 'inventoryReviewDue' },
  { label: 'Inventory review evidence', value: 'inventoryReviewNotes' },
  { label: 'Inventory fields not applicable', value: 'inventoryNotApplicable' },
] as const

export type AssetNotificationField = (typeof ASSET_NOTIFICATION_FIELD_OPTIONS)[number]['value']

export const ASSET_NOTIFICATION_FIELD_LABELS = Object.fromEntries(
  ASSET_NOTIFICATION_FIELD_OPTIONS.map(({ label, value }) => [value, label]),
) as Record<AssetNotificationField, string>

export const ASSET_NOTIFICATION_FIELDS = new Set<string>(
  ASSET_NOTIFICATION_FIELD_OPTIONS.map(({ value }) => value),
)

const SINGLE_RELATIONSHIP_FIELDS = new Set<AssetNotificationField>([
  'site',
  'assetClass',
  'mergedInto',
  'replacedBy',
])

const RELATIONSHIP_ARRAY_FIELDS = new Set<AssetNotificationField>(['manualTags', 'automaticTags'])

const PRIMITIVE_ARRAY_FIELDS = new Set<AssetNotificationField>(['protocols', 'purdueLevels'])

const DATE_FIELDS = new Set<AssetNotificationField>([
  'lastSeen',
  'lastImportedAt',
  'manufacturedAt',
  'inventoryReviewedAt',
  'inventoryReviewDue',
])

export const MAX_VALUE_LENGTH = 120
export const MAX_EVENT_TITLE_LENGTH = 200
export const MAX_EVENT_MESSAGE_LENGTH = 4000

export const ASSET_CREATED_EVENT_KEY = 'asset.created' as const
export const ASSET_CHANGED_EVENT_KEY = 'asset.changed' as const

export type AssetFieldDiff = {
  after: string
  before: string
  field: AssetNotificationField
  label: string
  rawAfter: unknown
  rawBefore: unknown
}

export type CustomFieldDiff = {
  after: string
  before: string
  fieldID: string
  rawAfter: unknown
  rawBefore: unknown
}

export type AssetFieldDiffResult = {
  builtIn: AssetFieldDiff[]
  custom: CustomFieldDiff[]
  nextSiteID: string | null
  previousSiteID: string | null
  siteChanged: boolean
}

export type RoleNotificationConfig = {
  id: string
  isAdmin: boolean
  notifyOnFieldChange: boolean
  notifyOnNewAsset: boolean
  siteIDs: string[]
  watchedCustomFields: string[]
  watchedFields: AssetNotificationField[]
}

export type RoleNotificationGroup = {
  builtIn: AssetFieldDiff[]
  custom: CustomFieldDiff[]
  roleIDs: string[]
}

export type AssetNotificationEventInput = {
  audience: 'roles'
  category: 'inventory'
  eventKey: typeof ASSET_CREATED_EVENT_KEY | typeof ASSET_CHANGED_EVENT_KEY
  link?: string
  message: string
  metadata: Record<string, unknown>
  severity: 'info'
  site: string
  sourceCollection: 'assets'
  sourceDocumentID: string
  targetRoles: string[]
  title: string
}

export const extractRelationshipID = (value: unknown): string | null => {
  if (typeof value === 'string') {
    const trimmed = value.trim()
    return trimmed || null
  }
  if (typeof value === 'number' && Number.isFinite(value)) return String(value)
  if (value && typeof value === 'object' && 'id' in value) {
    return extractRelationshipID((value as { id?: unknown }).id)
  }
  return null
}

const normalizePrimitive = (value: unknown): boolean | number | string | null => {
  if (value === null || value === undefined) return null
  if (typeof value === 'string') {
    const trimmed = value.trim()
    return trimmed === '' ? null : trimmed
  }
  if (typeof value === 'number') return Number.isFinite(value) ? value : null
  if (typeof value === 'boolean') return value
  return String(value)
}

const normalizeDate = (value: unknown): string | null => {
  if (value === null || value === undefined) return null
  if (value instanceof Date) {
    const ms = value.getTime()
    return Number.isFinite(ms) ? new Date(ms).toISOString() : null
  }
  if (typeof value === 'string') {
    const trimmed = value.trim()
    if (!trimmed) return null
    const parsed = Date.parse(trimmed)
    return Number.isFinite(parsed) ? new Date(parsed).toISOString() : trimmed
  }
  return String(value)
}

const normalizeStringArray = (value: unknown, extractIDs: boolean): string[] => {
  if (!Array.isArray(value)) return []
  const items = new Set<string>()
  for (const entry of value) {
    const normalized = extractIDs ? extractRelationshipID(entry) : normalizePrimitive(entry)
    if (normalized !== null) items.add(String(normalized))
  }
  return [...items].sort((a, b) => a.localeCompare(b))
}

type NormalizedNotApplicable = { field: string; reason: string }

const normalizeNotApplicable = (value: unknown): NormalizedNotApplicable[] => {
  if (!Array.isArray(value)) return []
  const seen = new Map<string, NormalizedNotApplicable>()
  for (const entry of value) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue
    const record = entry as { field?: unknown; reason?: unknown }
    const field = typeof record.field === 'string' ? record.field.trim() : ''
    const reason = typeof record.reason === 'string' ? record.reason.trim() : ''
    if (!field && !reason) continue
    const key = `${field}\0${reason}`
    if (!seen.has(key)) seen.set(key, { field, reason })
  }
  return [...seen.values()].sort(
    (a, b) => a.field.localeCompare(b.field) || a.reason.localeCompare(b.reason),
  )
}

const normalizeFieldValue = (field: AssetNotificationField, value: unknown): unknown => {
  if (SINGLE_RELATIONSHIP_FIELDS.has(field)) return extractRelationshipID(value)
  if (RELATIONSHIP_ARRAY_FIELDS.has(field)) return normalizeStringArray(value, true)
  if (PRIMITIVE_ARRAY_FIELDS.has(field)) return normalizeStringArray(value, false)
  if (DATE_FIELDS.has(field)) return normalizeDate(value)
  if (field === 'inventoryNotApplicable') return normalizeNotApplicable(value)
  return normalizePrimitive(value)
}

const valuesEqual = (a: unknown, b: unknown): boolean => {
  if (a === b) return true
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false
    return a.every((item, index) => valuesEqual(item, b[index]))
  }
  if (
    a !== null &&
    b !== null &&
    typeof a === 'object' &&
    typeof b === 'object' &&
    !Array.isArray(a) &&
    !Array.isArray(b)
  ) {
    const recA = a as Record<string, unknown>
    const recB = b as Record<string, unknown>
    const keysA = Object.keys(recA)
    const keysB = Object.keys(recB)
    return keysA.length === keysB.length && keysA.every((key) => valuesEqual(recA[key], recB[key]))
  }
  return false
}

export const truncateText = (value: string, maxLength: number): string => {
  const cleaned = value
    .replace(/[\r\n\t\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
  if (cleaned.length <= maxLength) return cleaned
  return `${cleaned.slice(0, Math.max(0, maxLength - 3)).trimEnd()}...`
}

export const formatNotificationValue = (value: unknown): string => {
  if (value === null || value === undefined || value === '') return '(empty)'
  if (typeof value === 'boolean') return value ? 'yes' : 'no'
  if (typeof value === 'number') return String(value)
  if (Array.isArray(value)) {
    if (!value.length) return '(empty)'
    const formatted = value.map((item) => {
      if (item && typeof item === 'object' && 'field' in item && 'reason' in item) {
        const entry = item as NormalizedNotApplicable
        return `${entry.field}: ${entry.reason}`
      }
      return String(item)
    })
    return truncateText(formatted.join(', '), MAX_VALUE_LENGTH)
  }
  return truncateText(String(value), MAX_VALUE_LENGTH)
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}

export const diffAssetFields = (
  previousDoc: Record<string, unknown> | null | undefined,
  nextDoc: Record<string, unknown>,
): AssetFieldDiffResult => {
  const before = previousDoc ?? {}
  const builtIn: AssetFieldDiff[] = []

  for (const { label, value: field } of ASSET_NOTIFICATION_FIELD_OPTIONS) {
    const rawBefore = normalizeFieldValue(field, before[field])
    const rawAfter = normalizeFieldValue(field, nextDoc[field])
    if (valuesEqual(rawBefore, rawAfter)) continue
    builtIn.push({
      field,
      label,
      rawBefore,
      rawAfter,
      before: formatNotificationValue(rawBefore),
      after: formatNotificationValue(rawAfter),
    })
  }

  const customBefore = asRecord(before.customFields)
  const customAfter = asRecord(nextDoc.customFields)
  const customIDs = [...new Set([...Object.keys(customBefore), ...Object.keys(customAfter)])].sort(
    (a, b) => a.localeCompare(b),
  )
  const custom: CustomFieldDiff[] = []
  for (const fieldID of customIDs) {
    const rawBefore = normalizePrimitive(customBefore[fieldID])
    const rawAfter = normalizePrimitive(customAfter[fieldID])
    if (valuesEqual(rawBefore, rawAfter)) continue
    custom.push({
      fieldID,
      rawBefore,
      rawAfter,
      before: formatNotificationValue(rawBefore),
      after: formatNotificationValue(rawAfter),
    })
  }

  const previousSiteID = extractRelationshipID(before.site)
  const nextSiteID = extractRelationshipID(nextDoc.site)
  const siteChanged = Boolean(previousSiteID && nextSiteID && previousSiteID !== nextSiteID)

  return { builtIn, custom, previousSiteID, nextSiteID, siteChanged }
}

export const validateAssetNotificationSettings = (input: {
  notifyOnFieldChange?: unknown
  watchedCustomFields?: unknown
  watchedFields?: unknown
}): true | string => {
  if (input.notifyOnFieldChange !== true) return true
  const watchedFields = Array.isArray(input.watchedFields)
    ? input.watchedFields.filter((value) => typeof value === 'string' && value.trim().length > 0)
    : []
  const watchedCustomFields = Array.isArray(input.watchedCustomFields)
    ? input.watchedCustomFields.filter((value) => extractRelationshipID(value) !== null)
    : []
  if (!watchedFields.length && !watchedCustomFields.length) {
    return 'Select at least one built-in or custom asset field when field-change notifications are enabled.'
  }
  return true
}

export const roleMatchesSite = (
  role: RoleNotificationConfig,
  ancestorSiteIDs: ReadonlySet<string>,
): boolean => role.isAdmin || role.siteIDs.some((id) => ancestorSiteIDs.has(id))

export const groupRolesForNewAsset = (
  roles: RoleNotificationConfig[],
  ancestorSiteIDs: ReadonlySet<string>,
): string[] =>
  roles
    .filter((role) => role.notifyOnNewAsset && roleMatchesSite(role, ancestorSiteIDs))
    .map((role) => role.id)

export const groupRolesForFieldChanges = (
  roles: RoleNotificationConfig[],
  ancestorSiteIDs: ReadonlySet<string>,
  diff: Pick<AssetFieldDiffResult, 'builtIn' | 'custom'>,
): RoleNotificationGroup[] => {
  const groups = new Map<string, RoleNotificationGroup>()

  for (const role of roles) {
    if (!role.notifyOnFieldChange || !roleMatchesSite(role, ancestorSiteIDs)) continue
    const watchedBuiltIn = new Set<string>(role.watchedFields)
    const watchedCustom = new Set<string>(role.watchedCustomFields)
    const matchedBuiltIn = diff.builtIn.filter((item) => watchedBuiltIn.has(item.field))
    const matchedCustom = diff.custom.filter((item) => watchedCustom.has(item.fieldID))
    if (!matchedBuiltIn.length && !matchedCustom.length) continue

    const signature = [
      ...matchedBuiltIn.map((item) => `field:${item.field}`),
      ...matchedCustom.map((item) => `custom:${item.fieldID}`),
    ]
      .sort((a, b) => a.localeCompare(b))
      .join('\0')

    const existing = groups.get(signature)
    if (existing) existing.roleIDs.push(role.id)
    else {
      groups.set(signature, {
        builtIn: matchedBuiltIn,
        custom: matchedCustom,
        roleIDs: [role.id],
      })
    }
  }

  return [...groups.values()]
}

export const groupRolesForSiteDeparture = (
  roles: RoleNotificationConfig[],
  previousAncestors: ReadonlySet<string>,
  nextAncestors: ReadonlySet<string>,
): string[] =>
  roles
    .filter(
      (role) =>
        role.notifyOnFieldChange &&
        roleMatchesSite(role, previousAncestors) &&
        !roleMatchesSite(role, nextAncestors) &&
        role.watchedFields.includes('site'),
    )
    .map((role) => role.id)

const displayAssetName = (assetName: string | null | undefined, assetID: string): string => {
  const cleaned = typeof assetName === 'string' ? truncateText(assetName, 120) : ''
  return cleaned || assetID
}

export const formatNewAssetEvent = (input: {
  assetID: string
  assetName?: string | null
  assetSiteID: string
  importSource?: string | null
  targetRoles: string[]
}): AssetNotificationEventInput => {
  const name = displayAssetName(input.assetName, input.assetID)
  const source =
    typeof input.importSource === 'string' && input.importSource.trim()
      ? truncateText(input.importSource, 60)
      : null
  const message = truncateText(
    source
      ? `New asset "${name}" was found via ${source}.`
      : `New asset "${name}" was added to the site inventory.`,
    MAX_EVENT_MESSAGE_LENGTH,
  )

  return {
    audience: 'roles',
    category: 'inventory',
    eventKey: ASSET_CREATED_EVENT_KEY,
    link: `/admin/collections/assets/${input.assetID}`,
    message,
    metadata: {
      assetID: input.assetID,
      event: 'created',
      ...(source ? { importSource: source } : {}),
    },
    severity: 'info',
    site: input.assetSiteID,
    sourceCollection: 'assets',
    sourceDocumentID: input.assetID,
    targetRoles: input.targetRoles,
    title: truncateText(`New asset found: ${name}`, MAX_EVENT_TITLE_LENGTH),
  }
}

export const formatChangedAssetEvent = (input: {
  assetID: string
  assetName?: string | null
  assetSiteID: string
  builtIn: AssetFieldDiff[]
  custom: CustomFieldDiff[]
  customFieldLabels?: ReadonlyMap<string, string>
  targetRoles: string[]
}): AssetNotificationEventInput => {
  const name = displayAssetName(input.assetName, input.assetID)
  const header = `Asset "${name}" was updated:`
  const lines: string[] = []
  const changedFields: string[] = []

  for (const change of input.builtIn) {
    changedFields.push(change.field)
    lines.push(`- ${change.label}: ${change.before} -> ${change.after}`)
  }
  for (const change of input.custom) {
    const label = input.customFieldLabels?.get(change.fieldID)
    if (!label) continue
    changedFields.push(`customFields.${change.fieldID}`)
    lines.push(`- ${truncateText(label, 80)}: ${change.before} -> ${change.after}`)
  }

  let message = header
  for (let index = 0; index < lines.length; index++) {
    const candidate = `${message}\n${lines[index]}`
    const remaining = lines.length - index - 1
    const overflowNotice = remaining > 0 ? `\n...and ${remaining} more changed fields.` : ''
    if (candidate.length + overflowNotice.length > MAX_EVENT_MESSAGE_LENGTH) {
      message = `${message}\n...and ${lines.length - index} more changed fields.`
      break
    }
    message = candidate
  }

  return {
    audience: 'roles',
    category: 'inventory',
    eventKey: ASSET_CHANGED_EVENT_KEY,
    link: `/admin/collections/assets/${input.assetID}`,
    message,
    metadata: {
      assetID: input.assetID,
      changedFields,
      event: 'changed',
    },
    severity: 'info',
    site: input.assetSiteID,
    sourceCollection: 'assets',
    sourceDocumentID: input.assetID,
    targetRoles: input.targetRoles,
    title: truncateText(`Asset updated: ${name}`, MAX_EVENT_TITLE_LENGTH),
  }
}

export const formatSiteDepartureEvent = (input: {
  assetID: string
  assetName?: string | null
  previousSiteID: string
  targetRoles: string[]
}): AssetNotificationEventInput => {
  const name = displayAssetName(input.assetName, input.assetID)
  return {
    audience: 'roles',
    category: 'inventory',
    eventKey: ASSET_CHANGED_EVENT_KEY,
    message: truncateText(
      `Asset "${name}" was transferred to another site outside your scope.`,
      MAX_EVENT_MESSAGE_LENGTH,
    ),
    metadata: {
      assetID: input.assetID,
      changedFields: ['site'],
      event: 'transferred-out',
    },
    severity: 'info',
    site: input.previousSiteID,
    sourceCollection: 'assets',
    sourceDocumentID: input.assetID,
    targetRoles: input.targetRoles,
    title: truncateText(`Asset moved out of site: ${name}`, MAX_EVENT_TITLE_LENGTH),
  }
}
