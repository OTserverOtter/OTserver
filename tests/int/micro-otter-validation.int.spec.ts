import { randomUUID, X509Certificate } from 'node:crypto'
import { rootCertificates } from 'node:tls'
import { createPayloadRequest, getPayload } from 'payload'
import { describe, expect, it, vi } from 'vitest'
import config from '@/payload.config'
import { ensureAdminRole } from '../../src/collections/UserRoles'
import {
  getOtterScanner,
  pollOtter,
  requestMicroOtterClientCert,
  runOtterNow,
} from '../../src/otter/controller'
import {
  decryptOtterCredentials,
  encryptOtterCredentials,
  requireCustomSelfReportCapability,
  tokenDigest,
  validateInternalMicroOtterConfig,
  validateOtterConfiguration,
  validateOtterCredentials,
  validateSelfReportConfig,
} from '../../src/otter/security'
import { testMicroOtterCertificate, testMicroOtterKey } from '../fixtures/microOtterCertificates'
import { siteTypeID } from '../siteType'

const target = '192.0.2.10'
const fingerprint = 'a'.repeat(64)

describe('Internal Micro-Otter policy validation', () => {
  it('accepts a bounded dual-stack mTLS listener and preserves its privacy settings', () => {
    const policy = {
      enabled: true,
      port: 65_535,
      listenAddresses: ['127.0.0.1', '::1'],
      allowedNetworks: ['192.0.2.10/32', '2001:db8::1/128'],
      authMode: 'mtls_pq',
      clientCaPem: testMicroOtterCertificate,
      sections: { software: false },
      excludeFields: ['hardware.serial_number'],
    }
    expect(validateInternalMicroOtterConfig(policy)).toEqual(policy)
    expect(validateInternalMicroOtterConfig({ enabled: false, clientCaPem: null })).toEqual({
      enabled: false,
      clientCaPem: null,
    })
  })

  it.each([
    ['non-object policy', 'enabled', /configuration must be an object/],
    ['array policy', [], /configuration must be an object/],
    ['inline password', { password: 'write-only' }, /unsupported.*password/i],
    ['non-boolean switch', { enabled: 'true' }, /enabled must be a boolean/],
    ['fractional port', { port: 7984.5 }, /port must be an integer/],
    ['zero port', { port: 0 }, /port must be an integer/],
    ['port overflow', { port: 65_536 }, /port must be an integer/],
    ['scalar listener', { listenAddresses: '127.0.0.1' }, /listen addresses/],
    ['empty listeners', { listenAddresses: [] }, /listen addresses/],
    ['too many listeners', { listenAddresses: Array(17).fill('::1') }, /listen addresses/],
    ['non-IP listener', { listenAddresses: ['localhost'] }, /listen addresses/],
    ['non-string listener', { listenAddresses: [1] }, /listen addresses/],
    ['scalar allowlist', { allowedNetworks: '192.0.2.0/24' }, /allowed networks/],
    ['empty allowlist', { allowedNetworks: [] }, /allowed networks/],
    ['too many networks', { allowedNetworks: Array(65).fill('::1/128') }, /allowed networks/],
    ['non-string CIDR', { allowedNetworks: [24] }, /allowed networks/],
    ['overlong CIDR', { allowedNetworks: ['1'.repeat(65)] }, /allowed networks/],
    ['bare IP', { allowedNetworks: ['192.0.2.1'] }, /allowed networks/],
    ['non-numeric prefix', { allowedNetworks: ['192.0.2.0/abc'] }, /allowed networks/],
    ['IPv4 prefix overflow', { allowedNetworks: ['192.0.2.0/33'] }, /allowed networks/],
    ['IPv6 prefix overflow', { allowedNetworks: ['2001:db8::/129'] }, /allowed networks/],
    ['non-text authentication mode', { authMode: 1 }, /authentication mode/],
    ['unsupported authentication mode', { authMode: 'basic' }, /authentication mode/],
    ['non-text username', { username: 1 }, /username must be non-empty text/],
    ['whitespace username', { username: '  ' }, /username must be non-empty text/],
    ['overlong username', { username: 'a'.repeat(129) }, /username must be non-empty text/],
    ['non-text CA', { clientCaPem: {} }, /65,536 bytes/],
    ['overlong UTF-8 CA', { clientCaPem: 'é'.repeat(32_769) }, /65,536 bytes/],
    [
      'blank mTLS CA',
      { enabled: true, authMode: 'mtls_pq', clientCaPem: ' ' },
      /requires a client CA/,
    ],
  ])('rejects %s', (_name, policy, message) => {
    expect(() => validateInternalMicroOtterConfig(policy)).toThrow(message)
  })
})

describe('Self-report privacy validation', () => {
  it.each([
    [null, /configuration must be an object/],
    [42, /configuration must be an object/],
    [[], /configuration must be an object/],
    [{ collectors: {} }, /unsupported.*collectors/i],
    [{ sections: null }, /sections must be an object/],
    [{ sections: 'hardware' }, /sections must be an object/],
    [{ sections: [] }, /sections must be an object/],
    [{ sections: { passwords: false } }, /unsupported.*passwords/i],
    [{ sections: { hardware: 'false' } }, /section hardware must be a boolean/],
    [{ excludeFields: 'hardware.model' }, /list of at most 128/],
    [{ excludeFields: Array(129).fill('hardware.model') }, /list of at most 128/],
    [{ excludeFields: [2] }, /dot-delimited field paths/],
    [{ excludeFields: [''] }, /dot-delimited field paths/],
    [{ excludeFields: ['a'.repeat(257)] }, /dot-delimited field paths/],
    [{ excludeFields: ['hardware. model'] }, /dot-delimited field paths/],
  ])('rejects malformed self-report settings %#', (settings, message) => {
    expect(() => validateSelfReportConfig(settings)).toThrow(message)
  })

  it('requires explicit capability even for exclusion-only privacy rules', () => {
    const config = { selfReport: true, selfReportConfig: { excludeFields: ['identity.hostname'] } }
    expect(() => requireCustomSelfReportCapability(config, undefined)).toThrow(
      /self-report-config-v1/,
    )
    expect(() => requireCustomSelfReportCapability(config, ['self-report-v2'])).toThrow(
      /self-report-config-v1/,
    )
    expect(() => requireCustomSelfReportCapability(config, ['self-report-config-v1'])).not.toThrow()
    expect(() =>
      requireCustomSelfReportCapability({ ...config, selfReport: false }, undefined),
    ).not.toThrow()
  })
})

describe('Remote Micro-Otter configuration and credentials', () => {
  const validate = (options: Record<string, unknown>) =>
    validateOtterConfiguration({ targets: [target], ...options })
  const validateKeyPair = (clientCertPem: string, clientKeyPem = testMicroOtterKey()) =>
    validateOtterCredentials({
      microOtterCredentials: { authMode: 'mtls_pq', clientCertPem, clientKeyPem },
    })

  it.each([
    [{ microOtterPort: '7984' }, /port must be an integer/],
    [{ microOtterPort: 65_536 }, /port must be an integer/],
    [{ microOtterAuthMode: false }, /authentication mode/],
    [{ microOtterTimeoutSeconds: 1.5 }, /timeout must be an integer/],
    [{ microOtterTimeoutSeconds: 0 }, /timeout must be an integer/],
    [{ microOtterTargets: target }, /valid IPv4/],
    [{ microOtterTargets: Array(1025).fill(target) }, /valid IPv4/],
    [{ microOtterTargets: [10] }, /valid IPv4/],
    [{ microOtterTargets: ['1'.repeat(65)] }, /valid IPv4/],
    [{ microOtterTargets: ['192.0.2.256'] }, /valid IPv4/],
    [{ microOtterTargets: ['192.0.0.0/16', target] }, /65,536-address scan limit/],
    [{ microOtterPinnedFingerprints: null }, /pinned fingerprints/],
    [{ microOtterPinnedFingerprints: fingerprint }, /pinned fingerprints/],
    [{ microOtterPinnedFingerprints: [] }, /pinned fingerprints/],
    [{ microOtterPinnedFingerprints: { [target]: 1 } }, /pinned fingerprints/],
    [{ microOtterPinnedFingerprints: { '192.0.2.256': fingerprint } }, /pinned fingerprints/],
  ])('rejects malformed remote configuration %#', (options, message) => {
    expect(() => validate(options)).toThrow(message)
  })

  it('accepts unpinned remote Micro-Otter scanning without a CA or pinned fingerprints', () => {
    const options = {
      microOtter: true,
      microOtterAuthMode: 'none',
      microOtterPinnedFingerprints: {},
    }
    expect(validate(options)).toMatchObject(options)
  })

  it('accepts the exact scan limit and a wildcard pin without a CA', () => {
    const options = {
      microOtter: true,
      microOtterTargets: ['192.0.0.0/16'],
      microOtterPinnedFingerprints: { '*': fingerprint },
    }
    expect(validate(options)).toMatchObject(options)
  })

  it.each([
    ['absent entry', null],
    ['non-object entry', 42],
    ['nested list', [[]]],
    ['unknown field', { authMode: 'none', privateKeyPath: '/private/key.pem' }],
    ['non-string mode', { authMode: false }],
    ['unsupported mode', { authMode: 'basic' }],
    ['non-string username', { username: 1, password: 'password' }],
    ['overlong username', { username: 'a'.repeat(513), password: 'password' }],
    ['non-string password', { password: false }],
    ['overlong password', { password: 'a'.repeat(4097) }],
    ['empty inferred credential', { password: '' }],
    ['mTLS without a pair', { authMode: 'mtls_pq' }],
    ['private key alone', { clientKeyPem: testMicroOtterKey() }],
    ['non-text client certificate', { clientCertPem: 1 }],
    ['non-text client key', { clientKeyPem: false }],
    ['overlong client certificate', { clientCertPem: 'é'.repeat(32_769) }],
    ['overlong client key', { clientKeyPem: 'é'.repeat(32_769) }],
  ])('rejects %s', (_name, credentials) => {
    expect(() => validateOtterCredentials({ microOtterCredentials: credentials })).toThrow(
      /credentials contain invalid entries/,
    )
  })

  it('requires an ML-DSA-65 certificate and an unencrypted private key for mTLS', () => {
    const clientKeyPem = testMicroOtterKey()
    const rsaCertificate = rootCertificates.find(
      (pem) => new X509Certificate(pem).publicKey.asymmetricKeyType === 'rsa',
    )!
    expect(() =>
      validateOtterCredentials({
        microOtterCredentials: {
          authMode: 'mtls_pq',
          clientCertPem: rsaCertificate,
          clientKeyPem,
        },
      }),
    ).toThrow(/ML-DSA-65 client certificate/)
    expect(() =>
      validateOtterCredentials({
        microOtterCredentials: {
          authMode: 'mtls_pq',
          clientCertPem: testMicroOtterCertificate,
          clientKeyPem: clientKeyPem.replaceAll('PRIVATE KEY', 'ENCRYPTED PRIVATE KEY'),
        },
      }),
    ).toThrow(/matching unencrypted PKCS#8 private key/)
  })

  it('rejects a non-ML-DSA-65 certificate anywhere in CA bundles and client chains', () => {
    const rsaCertificate = rootCertificates.find(
      (pem) => new X509Certificate(pem).publicKey.asymmetricKeyType === 'rsa',
    )!
    const mixed = `${testMicroOtterCertificate}\n${rsaCertificate}`
    expect(() => validate({ microOtterCaPem: mixed })).toThrow(/ML-DSA-65/)
    expect(() => validateInternalMicroOtterConfig({ clientCaPem: mixed })).toThrow(/ML-DSA-65/)
    expect(() => validateKeyPair(mixed)).toThrow(/All certificates in the chain/)
  })

  it('rejects a certificate with an ML-DSA-65 key and a different signature algorithm', () => {
    const der = Buffer.from(new X509Certificate(testMicroOtterCertificate).raw)
    const oid = Buffer.from('0609608648016503040312', 'hex')
    const signatureOid = der.lastIndexOf(oid)
    expect(signatureOid).toBeGreaterThan(0)
    // The outer signature identifier is the last algorithm OID in the fixture.
    der[signatureOid + oid.length - 1] = 0x11
    const certificate = `-----BEGIN CERTIFICATE-----\n${der.toString('base64')}\n-----END CERTIFICATE-----`
    expect(() => validate({ microOtterCaPem: certificate })).toThrow(/ML-DSA-65/)
    expect(() => validateKeyPair(certificate)).toThrow(/ML-DSA-65 client certificate/)
  })

  it('rejects expired and not-yet-valid certificates under the same validity rules for all roles', () => {
    const certificate = new X509Certificate(testMicroOtterCertificate)
    const clock = vi.spyOn(Date, 'now')
    try {
      for (const now of [
        certificate.validFromDate.getTime() - 1,
        certificate.validToDate.getTime() + 1,
      ]) {
        clock.mockReturnValue(now)
        expect(() => validate({ microOtterCaPem: testMicroOtterCertificate })).toThrow(
          /validity dates/,
        )
        expect(() =>
          validateInternalMicroOtterConfig({ clientCaPem: testMicroOtterCertificate }),
        ).toThrow(/validity dates/)
        expect(() => validateKeyPair(testMicroOtterCertificate)).toThrow(/validity dates/)
      }
    } finally {
      clock.mockRestore()
    }
  })

  it('rejects bytes appended to private-key DER without changing support for the seed-only key', () => {
    const clientKeyPem = testMicroOtterKey()
    const base64 = clientKeyPem.split('\n')[1]
    const trailing = Buffer.concat([Buffer.from(base64, 'base64'), Buffer.from([0])])
    const pem = `-----BEGIN PRIVATE KEY-----\n${trailing.toString('base64')}\n-----END PRIVATE KEY-----`
    expect(() => validateKeyPair(testMicroOtterCertificate, clientKeyPem)).not.toThrow()
    expect(() => validateKeyPair(testMicroOtterCertificate, pem)).toThrow(
      /matching unencrypted PKCS#8 private key/,
    )
  })

  it('rejects a certificate PEM whose base64 payload has excess padding', () => {
    const malformed = testMicroOtterCertificate.replace(
      '\n-----END CERTIFICATE-----',
      '==\n-----END CERTIFICATE-----',
    )
    expect(() => validate({ microOtterCaPem: malformed })).toThrow(/only valid PEM/)
  })

  it('rejects bytes appended to the certificate DER inside a valid PEM block', () => {
    const certificate = new X509Certificate(testMicroOtterCertificate)
    const payload = Buffer.concat([certificate.raw, Buffer.from('not a certificate')])
    const pem = `-----BEGIN CERTIFICATE-----\n${payload.toString('base64')}\n-----END CERTIFICATE-----`
    expect(() => validate({ microOtterCaPem: pem })).toThrow(/only valid PEM/)
  })
})

it('selects only compatible legacy credentials and refuses runs without authentication material', async () => {
  const payload = await getPayload({ config })
  const origin = 'https://otserver.example'
  const suffix = randomUUID()
  const loginPassword = 'FixturePassword123!'
  const user = await payload.create({
    collection: 'users',
    data: {
      email: `micro-validation-${suffix}@example.test`,
      name: 'Micro-Otter validation',
      password: loginPassword,
      role: (await ensureAdminRole(payload)).id,
    },
  })
  const { token } = await payload.login({
    collection: 'users',
    data: { email: user.email, password: loginPassword },
  })
  const site = await payload.create({
    collection: 'sites',
    data: { name: `Micro-Otter validation ${suffix}`, type: await siteTypeID(payload) },
  })
  const scanner = await payload.create({
    collection: 'otter-scanners',
    data: {
      name: 'Validation scanner',
      site: site.id,
      enabled: true,
      capabilities: ['micro-otter-v1'],
    },
  })
  const configuration = {
    targets: [target],
    microOtter: true,
    microOtterTargets: [],
    microOtterCaPem: ' ',
    microOtterPinnedFingerprints: { '*': fingerprint },
  }
  const profile = await payload.create({
    collection: 'otter-profiles',
    user,
    overrideAccess: false,
    data: { name: 'Legacy credentials', site: site.id, scanner: scanner.id, configuration },
  })
  const queue = async (authMode: 'auto' | 'password' | 'mtls_pq' | 'none', stored: unknown) => {
    await payload.update({
      collection: 'otter-profiles',
      id: profile.id,
      data: {
        configuration: {
          ...configuration,
          ...(authMode === 'mtls_pq'
            ? { microOtterCaPem: testMicroOtterCertificate, microOtterPinnedFingerprints: {} }
            : {}),
          microOtterAuthMode: authMode,
        },
      },
      user,
      overrideAccess: false,
    })
    // Older encrypted profiles can contain entries that current credential writes reject.
    await payload.update({
      collection: 'otter-profiles',
      id: profile.id,
      context: { otterCredentialWrite: true },
      user,
      overrideAccess: true,
      data: { encryptedCredentials: encryptOtterCredentials({ microOtterCredentials: stored }) },
    })
    return runOtterNow(
      await createPayloadRequest({
        config: payload.config,
        request: new Request(`${origin}/api/otter/v1/runs`, {
          method: 'POST',
          headers: {
            Authorization: `JWT ${token}`,
            'Content-Type': 'application/json',
            Origin: origin,
          },
          body: JSON.stringify({ scannerID: scanner.id, profileID: profile.id }),
        }),
      }),
    )
  }
  const readRun = async (response: Response) => {
    expect(response.status).toBe(201)
    const { id } = (await response.json()) as { id: string }
    return payload.findByID({ collection: 'otter-runs', id })
  }
  vi.stubEnv('OTSERVER_PUBLIC_URL', origin)
  try {
    const passwordRun = await readRun(
      await queue('password', [
        null,
        42,
        [],
        { password: 42 },
        { password: '' },
        { authMode: 'mtls_pq', password: 'irrelevant' },
        { password: 'legacy-password', username: 42 },
      ]),
    )
    expect(decryptOtterCredentials(passwordRun.encryptedCredentialsSnapshot)).toEqual({
      microOtterCredentials: [{ authMode: 'password', password: 'legacy-password' }],
    })
    expect(passwordRun.configSnapshot).not.toHaveProperty('microOtterTargets')
    expect(passwordRun.configSnapshot).not.toHaveProperty('microOtterCaPem')

    await expect(
      queue('mtls_pq', [
        { clientCertPem: false },
        { clientCertPem: ' ' },
        { clientCertPem: testMicroOtterCertificate, clientKeyPem: false },
        { clientCertPem: testMicroOtterCertificate, clientKeyPem: ' ' },
      ]),
    ).rejects.toThrow(/requires a stored Micro-Otter client certificate and private key/)

    const legacyPair = {
      clientCertPem: testMicroOtterCertificate,
      clientKeyPem: testMicroOtterKey(),
    }
    const mtlsRun = await readRun(await queue('mtls_pq', legacyPair))
    expect(decryptOtterCredentials(mtlsRun.encryptedCredentialsSnapshot)).toEqual({
      microOtterCredentials: [{ authMode: 'mtls_pq', ...legacyPair }],
    })
    expect(mtlsRun.configSnapshot).not.toHaveProperty('microOtterPinnedFingerprints')
    const anonymousRun = await readRun(await queue('none', legacyPair))
    expect(anonymousRun.encryptedCredentialsSnapshot).toBeNull()

    // New profiles default to microOtterAuthMode: 'auto', which omits microOtterAuthMode for
    // scanner auto-negotiation and forwards all valid stored Micro-Otter credentials.
    expect((profile.configuration as Record<string, unknown>).microOtterAuthMode).toBe('auto')
    const autoMixedRun = await readRun(
      await queue('auto', [
        null,
        { authMode: 'password', username: 'otter', password: 'auto-password' },
        { authMode: 'mtls_pq', ...legacyPair },
      ]),
    )
    expect(autoMixedRun.configSnapshot).not.toHaveProperty('microOtterAuthMode')
    expect(decryptOtterCredentials(autoMixedRun.encryptedCredentialsSnapshot)).toEqual({
      microOtterCredentials: [
        { authMode: 'password', username: 'otter', password: 'auto-password' },
        { authMode: 'mtls_pq', ...legacyPair },
        { authMode: 'none' },
      ],
    })
    const autoExplicitNoneRun = await readRun(
      await queue('auto', [{ authMode: 'none' }, { password: 'auto-only-password' }]),
    )
    expect(autoExplicitNoneRun.configSnapshot).not.toHaveProperty('microOtterAuthMode')
    expect(decryptOtterCredentials(autoExplicitNoneRun.encryptedCredentialsSnapshot)).toEqual({
      microOtterCredentials: [
        { authMode: 'none' },
        { authMode: 'password', password: 'auto-only-password' },
      ],
    })
    const autoEmptyRun = await readRun(await queue('auto', [{ password: '' }]))
    expect(autoEmptyRun.configSnapshot).not.toHaveProperty('microOtterAuthMode')
    expect(autoEmptyRun.encryptedCredentialsSnapshot).toBeNull()
  } finally {
    vi.unstubAllEnvs()
  }
})

it('initializes and fulfills scanner-generated ML-DSA-65 client certificates over the management API', async () => {
  const payload = await getPayload({ config: await config })
  const adminRole = await ensureAdminRole(payload)
  const suffix = randomUUID()
  const admin = await payload.create({
    collection: 'users',
    data: {
      email: `micro-otter-client-cert-${suffix}@example.com`,
      name: 'Micro-Otter Cert Admin',
      password: 'Password123!',
      role: adminRole.id,
    },
    overrideAccess: true,
  })
  const site = await payload.create({
    collection: 'sites',
    data: { name: `Micro-Otter Cert Site ${suffix}`, type: await siteTypeID(payload) },
    overrideAccess: true,
  })
  const scannerToken = `otter-cert-token-${randomUUID()}-${randomUUID()}`
  const scanner = await payload.create({
    collection: 'otter-scanners',
    context: { otterScannerUpdate: true },
    data: {
      capabilities: ['scan-v2', 'controller-v1', 'micro-otter-v1', 'micro-otter-client-cert-v1'],
      credentialExpiresAt: new Date(Date.now() + 86_400_000).toISOString(),
      credentialHash: tokenDigest(scannerToken),
      enabled: true,
      name: `Micro-Otter Cert Scanner ${suffix}`,
      site: site.id,
      version: '0.4.0',
    },
    overrideAccess: true,
  })

  const origin = 'https://otserver.example'
  const humanRequest = async (url: string, method: string, body?: unknown) =>
    createPayloadRequest({
      config: await config,
      request: new Request(url, {
        method,
        headers: {
          ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
          origin,
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      }),
    }).then((req) => {
      req.user = { ...admin, collection: 'users' }
      req.routeParams = { id: String(scanner.id) }
      return req
    })

  const scannerPoll = async (report: Record<string, unknown>) => {
    const req = await createPayloadRequest({
      config: await config,
      request: new Request(`${origin}/api/otter/v1/poll`, {
        method: 'POST',
        headers: {
          authorization: `Otter ${scannerToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          version: '0.4.0',
          buildTarget: 'x86_64-unknown-linux-gnu',
          osVersion: 'Linux',
          binaryDigest: 'b'.repeat(64),
          capabilities: [
            'scan-v2',
            'controller-v1',
            'micro-otter-v1',
            'micro-otter-client-cert-v1',
          ],
          interfaces: ['eth0'],
          ...report,
        }),
      }),
    })
    return pollOtter(req)
  }

  // Saving an mTLS profile automatically requests scanner client certificate initialization.
  const profile = await payload.create({
    collection: 'otter-profiles',
    data: {
      configuration: {
        microOtter: true,
        microOtterAuthMode: 'mtls_pq',
        targets: [target],
      },
      name: `Micro-Otter mTLS Profile ${suffix}`,
      scanner: scanner.id,
      site: site.id,
    },
    overrideAccess: false,
    user: admin,
  })

  // Scanner polls before generating: receives microOtterClientCertRequest with action "ensure".
  const firstPollRes = await scannerPoll({
    microOtterClientCert: { state: 'uninitialized' },
  })
  expect(firstPollRes.status).toBe(200)
  const firstPoll = (await firstPollRes.json()) as {
    microOtterClientCertRequest?: { action: string; requestId: string }
  }
  expect(firstPoll.microOtterClientCertRequest?.action).toBe('ensure')
  const firstRequestId = firstPoll.microOtterClientCertRequest?.requestId
  expect(firstRequestId).toBeTruthy()

  // Scanner fulfills the request with ML-DSA-65 public certs and fingerprints.
  const caFp = '1'.repeat(64)
  const clientFp = '2'.repeat(64)
  const expiresAt = new Date(Date.now() + 365 * 86_400_000).toISOString()
  const secondPollRes = await scannerPoll({
    microOtterClientCert: {
      state: 'ready',
      caCertPem: testMicroOtterCertificate,
      clientCertPem: testMicroOtterCertificate,
      caFingerprint: caFp,
      clientFingerprint: clientFp,
      expiresAt,
      requestId: firstRequestId,
    },
  })
  expect(secondPollRes.status).toBe(200)
  const secondPoll = (await secondPollRes.json()) as {
    microOtterClientCertRequest?: unknown
  }
  expect(secondPoll.microOtterClientCertRequest).toBeUndefined()

  // Human GET /api/otter/v1/scanners/:id exposes public CA & client cert PEMs.
  const readRes = await getOtterScanner(
    await humanRequest(`${origin}/api/otter/v1/scanners/${scanner.id}`, 'GET'),
  )
  expect(readRes.status).toBe(200)
  const scannerSummary = (await readRes.json()) as {
    microOtterClientCert: {
      caCertPem: string | null
      caFingerprint: string | null
      clientCertPem: string | null
      clientFingerprint: string | null
      pending: boolean
      status: string
    }
  }
  expect(scannerSummary.microOtterClientCert).toMatchObject({
    status: 'ready',
    pending: false,
    caCertPem: testMicroOtterCertificate,
    clientCertPem: testMicroOtterCertificate,
    caFingerprint: caFp,
    clientFingerprint: clientFp,
  })

  // Queueing an mTLS run without stored mTLS credentials succeeds using the scanner's managed cert.
  vi.stubEnv('OTSERVER_PUBLIC_URL', origin)
  try {
    const runReq = await humanRequest(`${origin}/api/otter/v1/runs`, 'POST', {
      authorized: true,
      profileID: String(profile.id),
      scannerID: String(scanner.id),
    })
    const runRes = await runOtterNow(runReq)
    expect(runRes.status).toBe(201)
    const { id: runId } = (await runRes.json()) as { id: string }
    const runDoc = await payload.findByID({ collection: 'otter-runs', id: runId })
    expect(decryptOtterCredentials(runDoc.encryptedCredentialsSnapshot)).not.toHaveProperty(
      'microOtterCredentials',
    )
    expect(runDoc.configSnapshot).toMatchObject({
      microOtter: true,
      microOtterAuthMode: 'mtls_pq',
    })

    // Explicit regenerate request via POST /api/otter/v1/scanners/:id/micro-otter-client-cert.
    const regenRes = await requestMicroOtterClientCert(
      await humanRequest(
        `${origin}/api/otter/v1/scanners/${scanner.id}/micro-otter-client-cert`,
        'POST',
        { action: 'regenerate' },
      ),
    )
    expect(regenRes.status).toBe(202)
    const thirdPollRes = await scannerPoll({
      microOtterClientCert: {
        state: 'ready',
        caCertPem: testMicroOtterCertificate,
        clientCertPem: testMicroOtterCertificate,
        caFingerprint: caFp,
        clientFingerprint: clientFp,
        expiresAt,
        requestId: firstRequestId,
      },
    })
    const thirdPoll = (await thirdPollRes.json()) as {
      microOtterClientCertRequest?: { action: string; requestId: string }
    }
    expect(thirdPoll.microOtterClientCertRequest?.action).toBe('regenerate')
    expect(thirdPoll.microOtterClientCertRequest?.requestId).not.toBe(firstRequestId)
  } finally {
    vi.unstubAllEnvs()
  }
})
