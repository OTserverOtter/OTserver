import { randomUUID } from 'node:crypto'
import { getPayload, handleEndpoints, type Payload } from 'payload'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import config from '@/payload.config'
import type { OtterScanner, User } from '@/payload-types'
import {
  encryptOtterCredentials,
  newToken,
  tokenDigest,
  validateInternalMicroOtterConfig,
} from '../../src/otter/security'
import { testMicroOtterCertificate } from '../fixtures/microOtterCertificates'
import { siteTypeID } from '../siteType'

const origin = 'https://otserver.example'
const leaseCapability = 'internal-micro-otter-lease-v1'
const legacyCapability = 'internal-micro-otter-v1'
const revision = 'a'.repeat(64)
const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString()
const policyReport = { state: 'running', policyRevision: revision, policyExpiresAt: expiresAt }
let payload: Payload
let siteID: string
let otherSiteID: string
let writer: string
let writerUser: User
let reader: string
const scannerIDs: string[] = []
const runIDs: string[] = []
const roleIDs: string[] = []
const userIDs: string[] = []

const request = (path: string, authorization?: string, body?: unknown, requestOrigin = origin) =>
  handleEndpoints({
    config: payload.config,
    path: `/api/otter/v1${path}`,
    request: new Request(`${origin}/api/otter/v1${path}`, {
      method: body === undefined ? 'GET' : 'POST',
      headers: {
        Origin: requestOrigin,
        ...(authorization ? { Authorization: authorization } : {}),
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    }),
  })

const credentialsPath = (id: string) => `/scanners/${id}/internal-micro-otter-credentials`

async function siteUser(access: 'read' | 'read-write') {
  const role = await payload.create({
    collection: 'user-roles',
    data: {
      name: `Embedded policy ${access} ${randomUUID()}`,
      otterConfig: true,
      permissions: [{ site: siteID, access }],
    },
  })
  roleIDs.push(role.id)
  const email = `embedded-policy-${randomUUID()}@example.test`
  const password = newToken()
  const user = await payload.create({
    collection: 'users',
    data: { name: 'Embedded policy operator', email, password, role: role.id },
  })
  if (access === 'read-write') writerUser = user
  userIDs.push(user.id)
  const login = await payload.login({ collection: 'users', data: { email, password } })
  return `JWT ${login.token}`
}

async function createScanner(data: Partial<OtterScanner> = {}) {
  const credential = newToken()
  const scanner = await payload.create({
    collection: 'otter-scanners',
    data: {
      name: 'Embedded inventory scanner',
      site: siteID,
      enabled: true,
      credentialHash: tokenDigest(credential),
      credentialExpiresAt: expiresAt,
      capabilities: [leaseCapability],
      ...data,
    },
  })
  scannerIDs.push(scanner.id)
  return { id: scanner.id, token: `Otter ${credential}` }
}

const readScanner = (id: string) => payload.findByID({ collection: 'otter-scanners', id })

beforeAll(async () => {
  payload = await getPayload({ config })
  const type = await siteTypeID(payload)
  siteID = (
    await payload.create({
      collection: 'sites',
      data: { name: `Embedded policy ${randomUUID()}`, type },
    })
  ).id
  otherSiteID = (
    await payload.create({
      collection: 'sites',
      data: { name: `Other embedded policy ${randomUUID()}`, type },
    })
  ).id
  writer = await siteUser('read-write')
  reader = await siteUser('read')
})

afterAll(async () => {
  for (const id of runIDs) await payload.delete({ collection: 'otter-runs', id })
  for (const id of scannerIDs) await payload.delete({ collection: 'otter-scanners', id })
  for (const id of userIDs) await payload.delete({ collection: 'users', id })
  for (const id of roleIDs) await payload.delete({ collection: 'user-roles', id })
  for (const id of [otherSiteID, siteID].filter(Boolean))
    await payload.delete({ collection: 'sites', id })
})

describe('Embedded Micro-Otter policy', () => {
  it('rejects invalid listener policies before forwarding them to a scanner', () => {
    const invalidPolicies = [
      [[], 'configuration must be an object'],
      [{ password: 'write-only' }, 'Unsupported internal Micro-Otter configuration option'],
      [{ enabled: 'false' }, 'enabled must be a boolean'],
      [{ port: 0 }, 'port must be an integer from 1 to 65535'],
      [{ port: 7984.5 }, 'port must be an integer from 1 to 65535'],
      [
        { listenAddresses: [] },
        'listen addresses must contain 1 to 16 valid IPv4 or IPv6 addresses',
      ],
      [
        { listenAddresses: ['inventory.example'] },
        'listen addresses must contain 1 to 16 valid IPv4 or IPv6 addresses',
      ],
      [
        { allowedNetworks: ['127.0.0.0/33'] },
        'allowed networks must contain 1 to 64 valid CIDR ranges',
      ],
      [{ allowedNetworks: ['::1/129'] }, 'allowed networks must contain 1 to 64 valid CIDR ranges'],
      [{ authMode: 'basic' }, 'authentication mode must be none, password, or mtls_pq'],
      [{ username: ' ' }, 'username must be non-empty text'],
      [{ enabled: true, authMode: 'mtls_pq' }, 'requires a client CA certificate'],
      [
        { enabled: true, authMode: 'mtls_pq', clientCaPem: ' ' },
        'requires a client CA certificate',
      ],
      [{ allowedNetworks: ['machine.example/24'] }, 'allowed networks must contain'],
      [{ allowedNetworks: ['x'.repeat(65)] }, 'allowed networks must contain'],
      [{ sections: [] }, 'sections must be an object'],
      [{ sections: { unexpected: false } }, 'Unsupported Internal Micro-Otter section'],
      [{ sections: { security: 'false' } }, 'section security must be a boolean'],
      [{ excludeFields: [''] }, 'exclude fields must be non-empty'],
      [
        { excludeFields: Array.from({ length: 129 }, () => 'hardware.serial_number') },
        'exclude fields must be a list',
      ],
    ] as const
    for (const [policy, message] of invalidPolicies) {
      expect(() => validateInternalMicroOtterConfig(policy)).toThrow(message)
    }
    expect(
      validateInternalMicroOtterConfig({
        enabled: false,
        authMode: 'mtls_pq',
        allowedNetworks: ['127.0.0.0/8', '::1/128'],
      }),
    ).toMatchObject({ enabled: false, authMode: 'mtls_pq' })
  })

  it('lets authorized users clear mTLS settings only when disabling or changing authentication', async () => {
    const scanner = await createScanner({
      internalMicroOtter: {
        enabled: true,
        authMode: 'mtls_pq',
        clientCaPem: testMicroOtterCertificate,
      },
    })
    const edit = (internalMicroOtter: OtterScanner['internalMicroOtter']) =>
      payload.update({
        collection: 'otter-scanners',
        id: scanner.id,
        user: writerUser,
        overrideAccess: false,
        data: { internalMicroOtter },
      })
    await expect(
      edit({
        enabled: true,
        authMode: 'mtls_pq',
        clientCaPem: '',
      }),
    ).rejects.toThrow('requires a client CA certificate')
    const stillEnabled = await (await request('/poll', scanner.token, {})).json()
    expect(stillEnabled.internalMicroOtter).toMatchObject({
      enabled: true,
      authMode: 'mtls_pq',
      clientCaPem: testMicroOtterCertificate,
    })
    await edit({ enabled: false, authMode: 'mtls_pq', clientCaPem: null, excludeFields: null })
    const disabled = await (await request('/poll', scanner.token, {})).json()
    expect(disabled.internalMicroOtter).toEqual({ enabled: false })
    expect(disabled.internalMicroOtterLease.revision).not.toBe(
      stillEnabled.internalMicroOtterLease.revision,
    )
  })

  it('scopes password reads and writes to authorized humans and never returns the secret', async () => {
    const scanner = await createScanner({ internalMicroOtter: { enabled: true } })
    const other = await createScanner({ site: otherSiteID })
    const path = credentialsPath(scanner.id)
    const password = newToken()

    expect(await (await request(path, reader)).json()).toEqual({ configured: false })
    expect((await request(credentialsPath(other.id), writer)).status).toBe(404)
    expect((await request(path, scanner.token)).status).toBe(403)
    expect((await request(path, reader, { password })).status).toBe(403)
    expect((await request(path, scanner.token, { password })).status).toBe(403)
    expect((await request(path, writer, { password }, 'https://foreign.example')).status).toBe(403)

    for (const invalid of [undefined, 123, ' ', 'x'.repeat(513)]) {
      const response = await request(path, writer, { password: invalid })
      expect(response.status).toBe(400)
      expect(await response.text()).toContain('Enter a valid non-empty password')
    }
    expect(await (await request(path, writer, { password })).json()).toEqual({ configured: true })
    expect(await (await request(path, reader)).json()).toEqual({ configured: true })
    const stored = await readScanner(scanner.id)
    expect(stored.internalMicroOtterEncryptedPassword).toMatch(/^v1\./)
    expect(stored.internalMicroOtterEncryptedPassword).not.toContain(password)
    const enabled = await (await request('/poll', scanner.token, {})).json()
    expect(enabled.internalMicroOtter).toMatchObject({
      enabled: true,
      authMode: 'password',
      password,
    })

    const replacement = newToken()
    expect(await (await request(path, writer, { password: replacement })).json()).toEqual({
      configured: true,
    })
    const replaced = await (await request('/poll', scanner.token, {})).json()
    expect(replaced.internalMicroOtter.password).toBe(replacement)
    expect(replaced.internalMicroOtterLease.revision).not.toBe(
      enabled.internalMicroOtterLease.revision,
    )
    expect(await (await request(path, writer, { clear: true })).json()).toEqual({
      configured: false,
    })
    expect(await (await request(path, reader)).json()).toEqual({ configured: false })
    expect((await readScanner(scanner.id)).internalMicroOtterEncryptedPassword).toBeNull()
    const disabled = await (await request('/poll', scanner.token, {})).json()
    expect(disabled.internalMicroOtter).toEqual({ enabled: false })
    expect(disabled.internalMicroOtterLease.revision).not.toBe(
      replaced.internalMicroOtterLease.revision,
    )
  })

  it('negotiates legacy delivery and sends the configured mTLS listener without a stored password', async () => {
    const scanner = await createScanner({
      capabilities: [legacyCapability],
      internalMicroOtterEncryptedPassword: encryptOtterCredentials({ password: newToken() }),
      internalMicroOtter: {
        enabled: true,
        authMode: 'mtls_pq',
        port: 7985,
        username: 'inventory',
        listenAddresses: ['::1'],
        allowedNetworks: ['::1/128'],
        clientCaPem: testMicroOtterCertificate,
        sections: { software: false },
        excludeFields: ['hardware.serial_number'],
      },
    })
    const legacy = await (await request('/poll', scanner.token, {})).json()
    expect(legacy).toMatchObject({
      action: 'idle',
      internalMicroOtter: {
        enabled: true,
        authMode: 'mtls_pq',
        port: 7985,
        username: 'inventory',
        listenAddresses: ['::1'],
        allowedNetworks: ['::1/128'],
        clientCaPem: testMicroOtterCertificate,
        sections: { software: false, hardware: true },
        excludeFields: ['hardware.serial_number'],
      },
    })
    expect(legacy.internalMicroOtter).not.toHaveProperty('password')
    expect(legacy).not.toHaveProperty('internalMicroOtterLease')
    const unsupported = await (await request('/poll', scanner.token, { capabilities: [] })).json()
    expect(unsupported).not.toHaveProperty('internalMicroOtter')
    expect(unsupported).not.toHaveProperty('internalMicroOtterLease')
  })

  it('uses safe defaults for pre-upgrade scanner records and withholds an unusable password policy', async () => {
    const scanner = await createScanner()
    // Store the partial group left by older versions without filling today's schema defaults.
    const scanners = payload.db.collections['otter-scanners']
    await scanners.updateOne(
      { _id: scanner.id },
      {
        $set: {
          internalMicroOtter: {
            enabled: true,
            authMode: null,
            port: null,
            username: null,
            listenAddresses: [],
            allowedNetworks: [],
          },
          internalMicroOtterEncryptedPassword: encryptOtterCredentials({
            password: 'legacy-password',
          }),
        },
      },
    )
    const fallback = await (await request('/poll', scanner.token, {})).json()
    expect(fallback.internalMicroOtter).toEqual({
      enabled: true,
      port: 7984,
      authMode: 'password',
      username: 'otter',
      password: 'legacy-password',
      listenAddresses: ['0.0.0.0'],
      allowedNetworks: ['127.0.0.0/8'],
      sections: {
        identity: true,
        hardware: true,
        os: true,
        network: true,
        software: true,
        security: true,
      },
    })
    for (const password of [42, ' ']) {
      await payload.update({
        collection: 'otter-scanners',
        id: scanner.id,
        context: { otterScannerUpdate: true },
        data: { internalMicroOtterEncryptedPassword: encryptOtterCredentials({ password }) },
      })
      const unavailable = await (await request('/poll', scanner.token, {})).json()
      expect(unavailable).toMatchObject({ action: 'idle' })
      expect(unavailable).not.toHaveProperty('internalMicroOtter')
      expect(unavailable).not.toHaveProperty('internalMicroOtterLease')
    }
    await scanners.updateOne({ _id: scanner.id }, { $unset: { internalMicroOtter: '' } })
    const unset = await (await request('/poll', scanner.token, {})).json()
    expect(unset.internalMicroOtter).toEqual({ enabled: false })
  })

  it('rejects malformed status reports and keeps the last accepted telemetry', async () => {
    const scanner = await createScanner()
    const fingerprint = 'AB'.repeat(32)
    const accepted = await request('/poll', scanner.token, {
      internalMicroOtter: {
        ...policyReport,
        state: 'error',
        fingerprint: ` ${fingerprint} `,
        error: ' Listener unavailable ',
        policyStale: true,
      },
    })
    expect(accepted.status).toBe(200)
    const telemetry = {
      internalMicroOtterStatus: 'error',
      internalMicroOtterFingerprint: fingerprint.toLowerCase(),
      internalMicroOtterError: 'Listener unavailable',
      internalMicroOtterPolicyRevision: revision,
      internalMicroOtterPolicyExpiresAt: expiresAt,
      internalMicroOtterPolicyStale: true,
    }
    expect(await readScanner(scanner.id)).toMatchObject(telemetry)
    const rejected = [
      [null, 'status is invalid'],
      [[], 'status is invalid'],
      ['running', 'status is invalid'],
      [{}, 'state is invalid'],
      [{ state: 'unknown' }, 'state is invalid'],
      [{ ...policyReport, fingerprint: 42 }, 'fingerprint is invalid'],
      [{ ...policyReport, fingerprint: 'invalid' }, 'fingerprint is invalid'],
      [{ ...policyReport, error: false }, 'error message is invalid'],
      [{ ...policyReport, error: 'x'.repeat(513) }, 'error message is invalid'],
      [{ ...policyReport, error: 'two\nlines' }, 'error message is invalid'],
      [{ ...policyReport, policyRevision: 42 }, 'policy status is invalid'],
      [{ ...policyReport, policyRevision: 'x'.repeat(64) }, 'policy status is invalid'],
      [{ ...policyReport, policyExpiresAt: 42 }, 'policy status is invalid'],
      [
        { ...policyReport, policyExpiresAt: '2026-01-01T00:00:00.000000000000Z' },
        'policy status is invalid',
      ],
      [{ ...policyReport, policyExpiresAt: 'unparseable' }, 'policy status is invalid'],
      [{ ...policyReport, policyExpiresAt: undefined }, 'policy status is invalid'],
      [{ ...policyReport, policyRevision: undefined }, 'policy status is invalid'],
      [{ ...policyReport, policyStale: 'true' }, 'policy status is invalid'],
    ] as const
    for (const [report, message] of rejected) {
      const response = await request('/poll', scanner.token, { internalMicroOtter: report })
      expect(response.status, JSON.stringify(report)).toBe(400)
      expect(await response.text()).toContain(message)
    }
    expect(await readScanner(scanner.id)).toMatchObject(telemetry)
    expect(
      (await request('/poll', scanner.token, { internalMicroOtter: { state: 'disabled' } })).status,
    ).toBe(200)
    expect(await readScanner(scanner.id)).toMatchObject({
      internalMicroOtterStatus: 'disabled',
      internalMicroOtterFingerprint: null,
      internalMicroOtterError: null,
      internalMicroOtterPolicyRevision: null,
      internalMicroOtterPolicyExpiresAt: null,
    })
  })

  it('reports an embedded lease on cancellation without renewing the scan lease', async () => {
    const lastSeenAt = new Date().toISOString()
    const scanner = await createScanner({
      lastSeenAt,
      internalMicroOtter: { enabled: true, authMode: 'none' },
    })
    const scanExpiry = new Date(Date.now() + 5 * 60_000).toISOString()
    const run = await payload.create({
      collection: 'otter-runs',
      data: {
        name: 'Cancelling scan',
        site: siteID,
        scanner: scanner.id,
        status: 'cancel-requested',
        leaseExpiresAt: scanExpiry,
      },
    })
    runIDs.push(run.id)
    await payload.update({
      collection: 'otter-scanners',
      id: scanner.id,
      context: { otterScannerUpdate: true },
      data: { currentRun: run.id },
    })
    const poll = await (await request('/poll', scanner.token, {})).json()
    expect(poll).toMatchObject({
      action: 'cancel',
      runID: run.id,
      internalMicroOtter: { enabled: true, authMode: 'none' },
    })
    const lease = poll.internalMicroOtterLease
    const heartbeat = `/runs/${run.id}/heartbeat`
    const report = {
      state: 'running',
      policyRevision: lease.revision,
      policyExpiresAt: lease.expiresAt,
    }
    const response = await request(heartbeat, scanner.token, { internalMicroOtter: report })
    const renewed = await response.json()
    expect(renewed).toMatchObject({
      cancelRequested: true,
      leaseExpiresAt: scanExpiry,
      internalMicroOtterLease: { revision: lease.revision },
    })
    expect(renewed).not.toHaveProperty('internalMicroOtter')
    expect(Date.parse(renewed.internalMicroOtterLease.expiresAt)).toBeGreaterThan(
      Date.parse(scanExpiry),
    )
    const scannerAfter = await readScanner(scanner.id)
    expect(scannerAfter).toMatchObject({
      lastSeenAt,
      internalMicroOtterPolicyRevision: lease.revision,
    })
    const sameStatus = { ...report, policyExpiresAt: renewed.internalMicroOtterLease.expiresAt }
    expect(
      (await request(heartbeat, scanner.token, { internalMicroOtter: sameStatus })).status,
    ).toBe(200)
    expect((await readScanner(scanner.id)).updatedAt).toBe(scannerAfter.updatedAt)

    await payload.update({
      collection: 'otter-runs',
      id: run.id,
      data: { leaseExpiresAt: new Date(0).toISOString() },
    })
    const expired = await request(heartbeat, scanner.token, { internalMicroOtter: sameStatus })
    expect(expired.status).toBe(409)
    expect(await expired.text()).toContain('scanner lease has expired')
  })

  it('accepts embedded status alongside adapter inventory without a MAC and rejects malformed companion reports', async () => {
    const scanner = await createScanner()
    const adapter = {
      name: 'loopback',
      friendlyName: 'Loopback',
      description: 'Software loopback',
      ipAddresses: ['::1'],
    }
    const poll = {
      computerName: 'inventory-host',
      networkAdapters: [adapter],
      internalMicroOtter: { ...policyReport, policyStale: false },
    }
    expect((await request('/poll', scanner.token, poll)).status).toBe(200)
    const reported = await readScanner(scanner.id)
    expect(reported).toMatchObject({
      computerName: poll.computerName,
      networkAdapters: [expect.objectContaining(adapter)],
      internalMicroOtterPolicyStale: false,
    })
    expect(reported.networkAdapters?.[0].macAddress).toBeFalsy()

    const invalidReports = [
      [{ passiveDropped: -1 }, 'passive drop count is invalid'],
      [{ passiveStatus: 'unknown' }, 'passive status is invalid'],
      [{ computerName: '\n' }, 'computer name is invalid'],
      [{ networkAdapters: Array.from({ length: 33 }, () => adapter) }, 'bounded list'],
      [{ networkAdapters: [null] }, 'network adapter is invalid'],
    ] as const
    for (const [invalid, message] of invalidReports) {
      const response = await request('/poll', scanner.token, { ...poll, ...invalid })
      expect(response.status).toBe(400)
      expect(await response.text()).toContain(message)
    }
    expect((await readScanner(scanner.id)).updatedAt).toBe(reported.updatedAt)
  })

  it('rotates only a live machine credential and preserves the embedded password and revision', async () => {
    const scanner = await createScanner({ internalMicroOtter: { enabled: true } })
    const path = '/credentials/rotate'
    const password = newToken()
    expect((await request(credentialsPath(scanner.id), writer, { password })).status).toBe(200)
    const before = await (await request('/poll', scanner.token, {})).json()
    expect((await request(path, writer, {})).status).toBe(401)
    const rotated = await request(path, scanner.token, {})
    expect(rotated.status).toBe(200)
    const replacement = await rotated.json()
    expect(`Otter ${replacement.credential}`).not.toBe(scanner.token)
    expect((await request(path, scanner.token, {})).status).toBe(401)
    expect((await request('/poll', scanner.token, {})).status).toBe(401)
    const refreshed = await (await request('/poll', `Otter ${replacement.credential}`, {})).json()
    expect(refreshed.internalMicroOtterLease.revision).toBe(before.internalMicroOtterLease.revision)
    expect(refreshed.internalMicroOtter.password).toBe(password)
    expect((await readScanner(scanner.id)).credentialExpiresAt).toBe(
      replacement.credentialExpiresAt,
    )
  })
})
