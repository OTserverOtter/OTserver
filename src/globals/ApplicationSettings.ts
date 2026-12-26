import {
  APIError,
  type Endpoint,
  type GlobalAfterChangeHook,
  type GlobalBeforeChangeHook,
  type GlobalBeforeOperationHook,
  type GlobalConfig,
  type PayloadRequest,
} from 'payload'
import { adminOnly, getAuthorization, hideFromNonAdmins } from '../access/authorization'
import { writeAudit } from '../collections/AuditLogs'
import { withRequestContext } from '../integrations/payload/context'
import { guardWorkerWrite } from '../integrations/payload/workerContext'
import { inTransaction, primeTransaction } from '../integrations/payload/transactions'
import { safeFailure } from '../jobs/errors'
import { getServerReleaseStatus, queueServerReleaseCheck } from '../application/serverReleases'
import {
  configuredControllerURL,
  DEFAULT_ASSET_IMPORT_CLEANUP_MAX_AGE_DAYS,
  DEFAULT_ASSET_IMPORT_CLEANUP_MAX_FILES,
  DEFAULT_EMAIL_FROM_NAME,
  DEFAULT_EMAIL_PORT,
  DEFAULT_EVENT_RETENTION_DAYS,
  encryptEmailPassword,
  isLoopbackControllerURL,
  MAX_ASSET_IMPORT_CLEANUP_AGE_DAYS,
  MAX_ASSET_IMPORT_CLEANUP_FILES,
  MAX_EMAIL_PORT,
  MAX_EVENT_RETENTION_DAYS,
  MIN_EMAIL_PORT,
  MIN_EVENT_RETENTION_DAYS,
  readApplicationSettings,
  validateControllerURL,
  validateEmailAddress,
  validateEmailHeaderText,
  validateEmailPort,
  validateEventRetentionDays,
  validateSmtpHost,
} from '../application/settings'
import {
  CSAF_FEED_TYPES,
  MAX_CUSTOM_CSAF_FEEDS,
  validateCsafFeedURL,
  validateCustomCsafFeeds,
} from '../vulnerabilities/sources'

const isLoopbackURL = (url: URL) =>
  ['http:', 'https:'].includes(url.protocol) && isLoopbackControllerURL(url)

const assertSameOriginBrowserRequest = async (
  req: PayloadRequest,
  crossOriginMessage = 'Cross-origin email credential requests are not allowed.',
) => {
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
      req.payload.logger.warn({
        event: 'application-settings.controller-url.invalid',
        error: safeFailure(error),
      })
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
          (isLoopbackURL(url) &&
            isLoopbackURL(browserURL) &&
            url.protocol === browserURL.protocol &&
            url.port === browserURL.port),
      )
    )
      return
  } catch {
    // Reject malformed Origin values identically to cross-origin requests.
  }
  throw new APIError(crossOriginMessage, 403)
}

const requireAdminUser = async (req: PayloadRequest) => {
  if (!req.user) throw new APIError('Authentication is required.', 401)
  if (!(await getAuthorization(req)).isAdmin)
    throw new APIError('Administrator access required.', 403)
}

const parseJsonBody = async (req: PayloadRequest): Promise<Record<string, unknown>> => {
  if (!req.json) throw new APIError('JSON body is required.', 400)
  let parsed: unknown
  try {
    parsed = await req.json()
  } catch {
    throw new APIError('Enter a valid JSON request body.', 400)
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
    throw new APIError('Enter a JSON object body.', 400)
  return parsed as Record<string, unknown>
}

const noStoreJson = (body: unknown, status = 200) =>
  Response.json(body, { status, headers: { 'Cache-Control': 'private, no-store' } })

export const checkServerRelease: Endpoint['handler'] = async (req) => {
  await requireAdminUser(req)
  await assertSameOriginBrowserRequest(req, 'Cross-origin release check requests are not allowed.')
  const job = await queueServerReleaseCheck(req, false)
  return noStoreJson({ jobID: String(job!.id) }, 202)
}

export const getEmailCredentials: Endpoint['handler'] = async (req) => {
  await requireAdminUser(req)
  const settings = await readApplicationSettings(req.payload, req)
  return noStoreJson({
    configured: Boolean(
      settings.email?.smtpPasswordConfigured && settings.email?.smtpPasswordCredential,
    ),
  })
}

export const setEmailCredentials: Endpoint['handler'] = async (req) => {
  await requireAdminUser(req)
  await assertSameOriginBrowserRequest(req)
  const data = await parseJsonBody(req)
  const clear = data.clear === true
  let encrypted: string | null = null
  if (!clear) {
    if (typeof data.password !== 'string' || !data.password.trim())
      throw new APIError('Enter a valid non-empty SMTP password.', 400)
    encrypted = encryptEmailPassword(data.password)
  }

  const configured = await inTransaction(req, async () => {
    const settings = await readApplicationSettings(req.payload, req)
    const nextConfigured = Boolean(encrypted)
    await withRequestContext(req, { emailCredentialsWrite: true }, () =>
      req.payload.updateGlobal({
        slug: 'application-settings',
        data: {
          email: {
            ...(settings.email || {}),
            smtpPasswordCredential: encrypted,
            smtpPasswordConfigured: nextConfigured,
          },
        } as Record<string, unknown>,
        overrideAccess: true,
        req,
      }),
    )
    return nextConfigured
  })

  return noStoreJson({ configured })
}

const normalizeSettings: GlobalBeforeChangeHook = async ({ data, originalDoc, req }) => {
  if (typeof data.controllerURL === 'string') data.controllerURL = data.controllerURL.trim()
  const vulnerabilityFeeds = data.vulnerabilityFeeds
  if (vulnerabilityFeeds && typeof vulnerabilityFeeds === 'object') {
    const customCsafFeeds = (vulnerabilityFeeds as Record<string, unknown>).customCsafFeeds
    if (Array.isArray(customCsafFeeds))
      (vulnerabilityFeeds as Record<string, unknown>).customCsafFeeds = customCsafFeeds.map(
        (feed) => {
          if (!feed || typeof feed !== 'object') return feed
          const row = feed as Record<string, unknown>
          return {
            ...row,
            name: typeof row.name === 'string' ? row.name.trim() : row.name,
            url: typeof row.url === 'string' ? row.url.trim() : row.url,
          }
        },
      )
  }

  if (data.email && typeof data.email === 'object') {
    const email = { ...(data.email as Record<string, unknown>) }
    for (const key of ['fromName', 'fromAddress', 'host', 'username'] as const) {
      if (typeof email[key] === 'string') email[key] = (email[key] as string).trim()
    }

    if (req.context.emailCredentialsWrite !== true) {
      const originalEmail =
        originalDoc?.email && typeof originalDoc.email === 'object'
          ? (originalDoc.email as Record<string, unknown>)
          : null
      const existing =
        originalEmail && Object.hasOwn(originalEmail, 'smtpPasswordCredential')
          ? originalEmail
          : typeof req.payload?.findGlobal === 'function'
            ? ((await readApplicationSettings(req.payload, req)).email as Record<
                string,
                unknown
              > | null)
            : originalEmail
      email.smtpPasswordCredential = existing?.smtpPasswordCredential ?? null
      email.smtpPasswordConfigured = Boolean(
        existing?.smtpPasswordConfigured && existing?.smtpPasswordCredential,
      )
    }

    for (const [key, label, max] of [
      ['fromName', 'From name', 120],
      ['username', 'SMTP username', 255],
    ] as const) {
      const check = validateEmailHeaderText(label, max)(email[key])
      if (check !== true) throw new APIError(check, 400)
    }
    const hostFormat = validateSmtpHost(email.host)
    if (hostFormat !== true) throw new APIError(hostFormat, 400)
    const fromFormat = validateEmailAddress(email.fromAddress)
    if (fromFormat !== true) throw new APIError(fromFormat, 400)
    const portValue = email.port ?? DEFAULT_EMAIL_PORT
    const portCheck = validateEmailPort(portValue)
    if (portCheck !== true) throw new APIError(portCheck, 400)
    email.port = portValue

    if (email.enabled === true) {
      if (typeof email.host !== 'string' || !email.host)
        throw new APIError('Enter an SMTP host when email delivery is enabled.', 400)
      if (typeof email.fromAddress !== 'string' || !email.fromAddress)
        throw new APIError('Enter a From address when email delivery is enabled.', 400)
    }

    data.email = email
  }

  return data
}

const startSettingsTransaction: GlobalBeforeOperationHook = async ({ args, operation, req }) => {
  if (operation !== 'update') return args
  await primeTransaction(req)
  await guardWorkerWrite(req)
  return args
}

const auditSettings: GlobalAfterChangeHook = async ({ doc, previousDoc, req }) => {
  await writeAudit({
    action: 'update',
    after: doc,
    before: previousDoc,
    req,
    targetCollection: 'application-settings',
  })
  return doc
}

export const ApplicationSettings: GlobalConfig = {
  slug: 'application-settings',
  label: 'Application settings',
  access: { read: adminOnly, update: adminOnly },
  admin: { group: 'Settings', hidden: hideFromNonAdmins },
  endpoints: [
    {
      path: '/email-credentials',
      method: 'get',
      handler: getEmailCredentials,
      custom: {
        openapi: {
          summary: 'Check whether an SMTP password is stored',
          description:
            'Administrator-only. Reports whether an encrypted SMTP password is stored without returning any secret value.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': {
              description: '{configured:boolean}',
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    properties: { configured: { type: 'boolean' } },
                    required: ['configured'],
                  },
                },
              },
            },
            '401': { description: 'Authentication required' },
            '403': { description: 'Administrator access required' },
          },
        },
      },
    },
    {
      path: '/email-credentials',
      method: 'post',
      handler: setEmailCredentials,
      custom: {
        openapi: {
          summary: 'Store or clear the encrypted SMTP password',
          description:
            'Administrator-only, same-origin browser request. Encrypts and stores an SMTP password or clears the stored password, writing an immutable audit entry.',
          security: [{ PayloadToken: [] }],
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: {
                    clear: { type: 'boolean' },
                  },
                },
              },
            },
          },
          responses: {
            '200': {
              description: '{configured:boolean}',
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    properties: { configured: { type: 'boolean' } },
                    required: ['configured'],
                  },
                },
              },
            },
            '400': { description: 'Invalid request body or password' },
            '401': { description: 'Authentication required' },
            '403': { description: 'Administrator access and same-origin request required' },
          },
        },
      },
    },
    {
      path: '/release-status',
      method: 'get',
      handler: getServerReleaseStatus,
      custom: {
        openapi: {
          summary: 'Read OTserver container release check status',
          description:
            'Administrator-only. Reports the running OTserver container version, release notification enablement, last check status, and latest known container release.',
          security: [{ PayloadToken: [] }],
          responses: {
            '200': {
              description:
                '{currentVersion,enabled,envDisabled,packageURL,requestedAt,lastCheckedAt,latestVersion,lastNotifiedVersion,lastNotifiedAt,error,jobID,active,processing}',
            },
            '401': { description: 'Authentication required' },
            '403': { description: 'Administrator access required' },
          },
        },
      },
    },
    {
      path: '/check-release',
      method: 'post',
      handler: checkServerRelease,
      custom: {
        openapi: {
          summary: 'Queue an OTserver container release check',
          description:
            'Administrator-only, same-origin browser request. Queues a maintenance job that checks ghcr.io/otserverotter/otserver for newer stable container releases and emits an in-application notification when a newer version is available.',
          security: [{ PayloadToken: [] }],
          responses: {
            '202': { description: '{jobID:string}' },
            '400': {
              description:
                'Release checks disabled by environment/settings or OTSERVER_VERSION is not a release version',
            },
            '401': { description: 'Authentication required' },
            '403': { description: 'Administrator access and same-origin request required' },
            '409': { description: 'Concurrent release check request conflict' },
          },
        },
      },
    },
  ],
  hooks: {
    beforeOperation: [startSettingsTransaction],
    beforeChange: [normalizeSettings],
    afterChange: [auditSettings],
  },
  fields: [
    {
      name: 'changeManagementEnabled',
      label: 'Enable change management',
      type: 'checkbox',
      defaultValue: false,
      admin: {
        description: 'Disabling hides the Changes register and preserves its records and history.',
        components: { Description: '@/components/Changes/ChangeSettingNotice' },
      },
    },
    {
      name: 'mcpEnabled',
      label: 'Enable MCP access',
      type: 'checkbox',
      defaultValue: false,
      admin: {
        description:
          'Allow MCP clients with administrator-issued keys to read permitted assets and sites. Issue keys under Settings > MCP keys.',
      },
    },
    {
      name: 'vulnerabilityFeeds',
      type: 'group',
      label: 'Vulnerability feeds',
      fields: [
        {
          name: 'automaticUpdates',
          label: 'Enable automatic vulnerability feed updates',
          type: 'checkbox',
          defaultValue: true,
          admin: {
            description:
              'Automatically download feeds. Manual updates and offline imports remain available when this is disabled.',
          },
        },
        {
          name: 'pullIntervalDays',
          label: 'Pull interval (days)',
          type: 'number',
          defaultValue: 7,
          min: 1,
          max: 365,
          admin: {
            step: 1,
            description: 'Automatic updates run at this interval, from 1 to 365 days.',
          },
          validate: (value: unknown) =>
            (typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 365) ||
            'Enter a whole number from 1 to 365.',
        },
        {
          name: 'customCsafFeeds',
          label: 'Additional CSAF feeds',
          type: 'array',
          maxRows: MAX_CUSTOM_CSAF_FEEDS,
          validate: validateCustomCsafFeeds,
          admin: {
            description:
              'Add public HTTPS CSAF aggregators, provider metadata, or ROLIE feeds. Directory indexes and referenced advisories are discovered automatically.',
          },
          fields: [
            { name: 'name', type: 'text', required: true, maxLength: 120 },
            {
              name: 'type',
              label: 'Format',
              type: 'select',
              required: true,
              options: [
                { label: 'CSAF aggregator', value: CSAF_FEED_TYPES[0] },
                { label: 'Provider metadata', value: CSAF_FEED_TYPES[1] },
                { label: 'JSON ROLIE feed', value: CSAF_FEED_TYPES[2] },
              ],
            },
            {
              name: 'url',
              type: 'text',
              required: true,
              maxLength: 2048,
              validate: validateCsafFeedURL,
            },
          ],
        },
      ],
    },
    {
      name: 'otterReleaseImports',
      label: 'Enable daily Otter release imports',
      type: 'checkbox',
      defaultValue: false,
      admin: {
        description:
          'Import the latest stable GitHub release for all supported platforms every 24 hours. Scanner updates are assigned separately.',
      },
    },
    {
      name: 'metadataImports',
      label: 'Enable daily device metadata updates',
      type: 'checkbox',
      defaultValue: false,
      admin: {
        description:
          'Check OTserver Metadata on GitHub every 24 hours and import validated manufacturer and device records. Existing records missing upstream are retained.',
      },
    },
    {
      name: 'metadataSync',
      type: 'group',
      access: { update: () => false },
      admin: { hidden: true },
      fields: [
        { name: 'requestedAt', type: 'date' },
        { name: 'lastCheckedAt', type: 'date' },
        { name: 'lastSyncedAt', type: 'date' },
        { name: 'commitSHA', type: 'text' },
        { name: 'error', type: 'textarea' },
        { name: 'jobID', type: 'text' },
      ],
    },
    {
      name: 'otterReleaseSync',
      type: 'group',
      access: { update: () => false },
      admin: { hidden: true },
      fields: [
        { name: 'requestedAt', type: 'date' },
        { name: 'lastCheckedAt', type: 'date' },
        { name: 'lastSyncedAt', type: 'date' },
        { name: 'version', type: 'text' },
        { name: 'error', type: 'textarea' },
        { name: 'jobID', type: 'text' },
      ],
    },
    {
      name: 'controllerURL',
      label: 'Public controller URL',
      type: 'text',
      maxLength: 2048,
      validate: validateControllerURL,
      admin: {
        description:
          'Leave blank to use OTSERVER_PUBLIC_URL from the deployment environment. Remote URLs require HTTPS.',
      },
    },
    {
      name: 'queuedImports',
      label: 'Queued imports',
      type: 'select',
      defaultValue: 'deployment',
      options: [
        { label: 'Use deployment default', value: 'deployment' },
        { label: 'Enabled', value: 'enabled' },
        { label: 'Disabled', value: 'disabled' },
      ],
      admin: {
        description:
          'Controls new queued import submissions and retries. Jobs already accepted continue processing. The deployment default uses OTSERVER_QUEUED_IMPORTS.',
      },
    },
    {
      name: 'queuePassiveStatus',
      label: 'Queue passive status updates',
      type: 'checkbox',
      defaultValue: true,
      admin: {
        description:
          'Process passive discovery reports on the import worker queue instead of inline. Disabling applies reports inline; reports are never discarded.',
      },
    },
    {
      name: 'assetImportCleanup',
      type: 'group',
      label: 'Asset import file cleanup',
      fields: [
        {
          name: 'enabled',
          type: 'checkbox',
          defaultValue: false,
          label: 'Enable completed import file cleanup',
          admin: {
            description:
              'The maintenance worker checks this policy weekly. Import records remain. Only completed import files are removed; pending, running, and failed imports keep their files.',
          },
        },
        {
          name: 'maxFiles',
          type: 'number',
          defaultValue: DEFAULT_ASSET_IMPORT_CLEANUP_MAX_FILES,
          min: 1,
          max: MAX_ASSET_IMPORT_CLEANUP_FILES,
          label: 'Maximum retained files',
          admin: {
            step: 1,
            description:
              'Remove the oldest completed files when the total exceeds this count. Non-completed imports can keep the total above the limit.',
          },
          validate: (value: unknown) =>
            (typeof value === 'number' &&
              Number.isInteger(value) &&
              value >= 1 &&
              value <= MAX_ASSET_IMPORT_CLEANUP_FILES) ||
            `Enter a whole number from 1 to ${MAX_ASSET_IMPORT_CLEANUP_FILES}.`,
        },
        {
          name: 'maxAgeDays',
          type: 'number',
          defaultValue: DEFAULT_ASSET_IMPORT_CLEANUP_MAX_AGE_DAYS,
          min: 1,
          max: MAX_ASSET_IMPORT_CLEANUP_AGE_DAYS,
          label: 'Maximum file age (days)',
          admin: {
            step: 1,
            description:
              'Remove completed import files older than this age during maintenance, regardless of the file-count limit.',
          },
          validate: (value: unknown) =>
            (typeof value === 'number' &&
              Number.isInteger(value) &&
              value >= 1 &&
              value <= MAX_ASSET_IMPORT_CLEANUP_AGE_DAYS) ||
            `Enter a whole number from 1 to ${MAX_ASSET_IMPORT_CLEANUP_AGE_DAYS}.`,
        },
      ],
    },
    {
      name: 'events',
      type: 'group',
      label: 'Notifications & events',
      fields: [
        {
          name: 'retentionDays',
          label: 'Event retention (days)',
          type: 'number',
          defaultValue: DEFAULT_EVENT_RETENTION_DAYS,
          min: MIN_EVENT_RETENTION_DAYS,
          max: MAX_EVENT_RETENTION_DAYS,
          admin: {
            step: 1,
            description:
              'Automatically delete events and their acknowledgements older than this many days (1 to 3,650).',
          },
          validate: validateEventRetentionDays,
        },
        {
          name: 'serverReleaseNotifications',
          label: 'Notify on new OTserver releases',
          type: 'checkbox',
          defaultValue: true,
          admin: {
            description:
              'Check ghcr.io/otserverotter/otserver every 24 hours when running a tagged container image and notify Administrators and roles subscribed to System alerts when a newer release is available. Set OTSERVER_RELEASE_CHECKS=off to disable at the deployment level.',
          },
        },
      ],
    },
    {
      name: 'serverReleaseCheck',
      type: 'group',
      access: { update: () => false },
      admin: { hidden: true },
      fields: [
        { name: 'requestedAt', type: 'date' },
        { name: 'lastCheckedAt', type: 'date' },
        { name: 'latestVersion', type: 'text' },
        { name: 'lastNotifiedVersion', type: 'text' },
        { name: 'lastNotifiedAt', type: 'date' },
        { name: 'error', type: 'textarea' },
        { name: 'jobID', type: 'text' },
      ],
    },
    {
      name: 'email',
      type: 'group',
      label: 'Email notifications',
      fields: [
        {
          name: 'enabled',
          label: 'Enable email delivery',
          type: 'checkbox',
          defaultValue: false,
          admin: {
            description:
              'Disabled by default. When enabled, OTserver delivers notification and system emails through Payload CMS using the SMTP settings below.',
          },
        },
        {
          name: 'fromName',
          label: 'From name',
          type: 'text',
          defaultValue: DEFAULT_EMAIL_FROM_NAME,
          maxLength: 120,
          validate: validateEmailHeaderText('From name', 120),
          admin: {
            condition: (_, siblingData) => Boolean(siblingData?.enabled),
          },
        },
        {
          name: 'fromAddress',
          label: 'From address',
          type: 'text',
          maxLength: 254,
          validate: validateEmailAddress,
          admin: {
            condition: (_, siblingData) => Boolean(siblingData?.enabled),
            description: 'Sender email address. Required when email delivery is enabled.',
          },
        },
        {
          name: 'host',
          label: 'SMTP host',
          type: 'text',
          maxLength: 255,
          validate: validateSmtpHost,
          admin: {
            condition: (_, siblingData) => Boolean(siblingData?.enabled),
            description:
              'SMTP server hostname or IP address. Required when email delivery is enabled.',
          },
        },
        {
          name: 'port',
          label: 'SMTP port',
          type: 'number',
          defaultValue: DEFAULT_EMAIL_PORT,
          min: MIN_EMAIL_PORT,
          max: MAX_EMAIL_PORT,
          validate: validateEmailPort,
          admin: {
            step: 1,
            condition: (_, siblingData) => Boolean(siblingData?.enabled),
          },
        },
        {
          name: 'secure',
          label: 'Use implicit TLS (SMTPS)',
          type: 'checkbox',
          defaultValue: false,
          admin: {
            condition: (_, siblingData) => Boolean(siblingData?.enabled),
            description: 'Enable for implicit TLS connections (typically port 465).',
          },
        },
        {
          name: 'requireTLS',
          label: 'Require STARTTLS',
          type: 'checkbox',
          defaultValue: true,
          admin: {
            condition: (_, siblingData) => Boolean(siblingData?.enabled) && !siblingData?.secure,
            description: 'Upgrade plain connections with STARTTLS and fail if TLS is unavailable.',
          },
        },
        {
          name: 'username',
          label: 'SMTP username',
          type: 'text',
          maxLength: 255,
          validate: validateEmailHeaderText('SMTP username', 255),
          admin: {
            condition: (_, siblingData) => Boolean(siblingData?.enabled),
            description:
              'Optional. Leave blank if the SMTP server does not require authentication.',
          },
        },
        {
          name: 'smtpPasswordCredential',
          type: 'text',
          admin: { hidden: true },
          access: { read: () => false, update: () => false },
        },
        {
          name: 'smtpPasswordConfigured',
          type: 'checkbox',
          defaultValue: false,
          admin: { hidden: true },
          access: { update: () => false },
        },
        {
          name: 'smtpPasswordControl',
          type: 'ui',
          admin: {
            condition: (_, siblingData) => Boolean(siblingData?.enabled),
            components: { Field: '@/components/EmailPasswordField' },
          },
        },
      ],
    },
  ],
}
