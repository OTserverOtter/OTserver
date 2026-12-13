import config from '@/payload.config'
import { siteTypeID } from '../siteType'
import { spawn, execFileSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { networkInterfaces, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { getPayload, handleEndpoints } from 'payload'
import { describe, expect, it } from 'vitest'
import { validateMicroOtterInventoryV1 } from '../../src/importers/microOtter'
import { testMicroOtterCertificate, testMicroOtterKey } from '../fixtures/microOtterCertificates'

// Explicit opt-in: the normal TypeScript suite does not require a Rust toolchain.
describe.skipIf(!process.env.OTTER_CLIENT_BIN)('Rust controller interoperability', () => {
  it.each(['bare', 'http'])(
    'enrolls, imports, and restarts using %s URLs',
    async (format) => {
      const binary = resolve(process.env.OTTER_CLIENT_BIN!)
      const interfaces = JSON.parse(
        execFileSync(binary, ['interfaces', '--json'], { encoding: 'utf8' }),
      ) as { name: string; addresses: string[] }[]
      expect(interfaces.length).toBeGreaterThan(0)
      const payload = await getPayload({ config })
      const directory = await mkdtemp(join(tmpdir(), 'otter-client-'))
      const oldURL = process.env.OTSERVER_PUBLIC_URL
      const oldKey = process.env.OTSERVER_OTTER_ENCRYPTION_KEY
      process.env.OTSERVER_OTTER_ENCRYPTION_KEY = 'c'.repeat(64)
      const created: {
        collection:
          | 'sites'
          | 'user-roles'
          | 'users'
          | 'otter-scanners'
          | 'otter-profiles'
          | 'otter-runs'
          | 'asset-imports'
        id: string
      }[] = []
      const requests: { path: string; status: number }[] = []
      const incomingPaths: string[] = []
      const microOtterAssignments = new Map<string, { mode: string; fields: string[] }[]>()
      let client: ReturnType<typeof spawn> | undefined
      let microOtter: ReturnType<typeof spawn> | undefined
      let microOtterUploads = 0
      let output = ''
      const server = createServer(async (incoming, outgoing) => {
        try {
          const chunks: Buffer[] = []
          for await (const chunk of incoming) chunks.push(Buffer.from(chunk))
          const headers = new Headers()
          for (const [key, value] of Object.entries(incoming.headers)) {
            if (value !== undefined)
              headers.set(key, Array.isArray(value) ? value.join(', ') : value)
          }
          const path = incoming.url!
          incomingPaths.push(path)
          const body = Buffer.concat(chunks)
          const response = await handleEndpoints({
            config,
            path,
            request: new Request(`${process.env.OTSERVER_PUBLIC_URL}${path}`, {
              method: incoming.method,
              headers,
              ...(body.length ? { body: new Uint8Array(body) } : {}),
            }),
          })
          requests.push({ path, status: response.status })
          const responseBody = Buffer.from(await response.arrayBuffer())
          if (path === '/api/otter/v1/poll' && response.ok) {
            const { run } = JSON.parse(responseBody.toString())
            if (run?.configuration.microOtter) {
              const credentials = run.credentials.microOtterCredentials ?? []
              microOtterAssignments.set(
                run.id,
                credentials.map((entry: Record<string, unknown>) => ({
                  mode: entry.authMode,
                  fields: Object.keys(entry).sort(),
                })),
              )
            }
          }
          outgoing.writeHead(response.status, Object.fromEntries(response.headers))
          outgoing.end(responseBody)
        } catch {
          outgoing.writeHead(500).end()
        }
      })
      try {
        await new Promise<void>((done) => server.listen(0, '127.0.0.1', done))
        const address = server.address() as { port: number }
        const url = `http://127.0.0.1:${address.port}`
        process.env.OTSERVER_PUBLIC_URL = url
        const site = await payload.create({
          collection: 'sites',
          data: { name: `Client lab ${randomUUID()}`, type: await siteTypeID(payload) },
        })
        created.push({ collection: 'sites', id: site.id })
        const role = await payload.create({
          collection: 'user-roles',
          data: {
            name: `Client operator ${randomUUID()}`,
            otterConfig: true,
            permissions: [{ site: site.id, access: 'read-write' }],
          },
        })
        created.push({ collection: 'user-roles', id: role.id })
        const apiKey = randomUUID()
        const user = await payload.create({
          collection: 'users',
          data: {
            name: 'Client lab',
            email: `client-${randomUUID()}@example.test`,
            password: randomUUID(),
            role: role.id,
            enableAPIKey: true,
            apiKey,
          },
        })
        created.push({ collection: 'users', id: user.id })
        const management = async (path: string, body?: unknown) => {
          const response = await fetch(`${url}/api/otter/v1/${path}`, {
            method: body === undefined ? 'GET' : 'POST',
            headers: {
              Origin: url,
              Authorization: `users API-Key ${apiKey}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify(body),
          })
          expect(response.ok, `${path}: HTTP ${response.status}`).toBe(true)
          return response.json()
        }
        const scanner = (await management('scanners', { name: 'Rust client', site: site.id })) as {
          enrollmentToken: string
          scanner: { id: string }
        }
        created.push({ collection: 'otter-scanners', id: scanner.scanner.id })
        const profile = await payload.create({
          collection: 'otter-profiles',
          overrideAccess: false,
          user,
          data: {
            name: 'Read-only client interoperability',
            site: site.id,
            scanner: scanner.scanner.id,
            configuration: {
              targets: ['192.0.2.1'],
              interface: interfaces[0].name,
              sourceMac: '00:11:22:33:44:55',
              noProtocols: true,
              noArp: true,
              noProfinet: true,
              noSnmp: true,
              noLldp: true,
              noCdp: true,
            },
          },
        })
        created.push({ collection: 'otter-profiles', id: profile.id })
        const startClient = (
          serverURL: string,
          enroll: boolean,
          overwriteStateDir = false,
          enrollmentToken = scanner.enrollmentToken,
        ) => {
          client = spawn(binary, [
            'controller',
            '--server-url',
            serverURL,
            '--state-dir',
            join(directory, 'state'),
            '--file-credentials',
            '--poll-seconds',
            '1',
            ...(enroll ? ['--enroll'] : []),
            ...(overwriteStateDir ? ['--overwrite-state-dir'] : []),
            '--ack-authorized',
          ])
          client.stdout!.on('data', (chunk) => {
            output += chunk.toString()
          })
          client.stderr!.on('data', (chunk) => {
            output += chunk.toString()
          })
          const exited = new Promise<never>((_, reject) => {
            client!.once('error', reject)
            client!.once('close', (code, signal) => {
              reject(new Error(`Rust controller exited (${code ?? signal}): ${output}`))
            })
          })
          client.stdin!.end(enroll ? `${enrollmentToken}\n` : undefined)
          return exited
        }
        let saved: {
          serverUrl?: string
          scanner?: { id: string; site: string }
          assignment?: { id: string; phase: string; importId?: string }
          fileCredential?: { credential: string }
        } = {}
        // A takeover must replace the previous controller binding without replaying its work or deleting exports.
        const stateDirectory = join(directory, 'state')
        await mkdir(stateDirectory, { mode: 0o700 })
        const previousState = JSON.stringify({
          serverUrl: 'https://previous-controller.example/',
          scanner: { id: 'previous-scanner', name: 'Previous scanner', site: 'previous-site' },
          credentialExpiresAt: '',
          fileCredential: {
            credential: 'p'.repeat(43),
            credentialExpiresAt: new Date(Date.now() + 86400_000).toISOString(),
          },
          assignment: { id: 'previous-run', phase: 'scanning', status: 'failed', importId: null },
          pendingImports: [{ id: 'previous-import', status: 'pending', retries: 0 }],
        })
        await writeFile(join(stateDirectory, 'agent-state.json'), previousState, { mode: 0o600 })
        await writeFile(
          join(stateDirectory, 'previous-run.otserver.json'),
          'retained previous export',
          { mode: 0o600 },
        )
        await expect(startClient(url, true, true, 'i'.repeat(43))).rejects.toThrow(
          /Scanner credential is expired or not accepted/,
        )
        expect(await readFile(join(stateDirectory, 'agent-state.json'), 'utf8')).toBe(previousState)
        const rejectedEnrollmentLog = await readFile(join(stateDirectory, 'controller.log'), 'utf8')
        expect(rejectedEnrollmentLog).toContain('POST /api/otter/v1/enroll: HTTP 401')
        expect(rejectedEnrollmentLog).not.toContain('i'.repeat(43))
        await Promise.race([
          startClient(format === 'bare' ? `127.0.0.1:${address.port}` : url, true, true),
          expect
            .poll(
              async () => {
                try {
                  const enrolled = JSON.parse(
                    await readFile(join(stateDirectory, 'agent-state.json'), 'utf8'),
                  )
                  return (
                    enrolled.scanner?.id === scanner.scanner.id &&
                    Boolean(enrolled.fileCredential?.credential)
                  )
                } catch {
                  return false
                }
              },
              { timeout: 60_000 },
            )
            .toBe(true),
        ])
        const enrolledScanner = await payload.findByID({
          collection: 'otter-scanners',
          id: scanner.scanner.id,
          depth: 0,
        })
        expect(enrolledScanner.version).toBeTruthy()
        expect(enrolledScanner.capabilities).toContain('self-report-v1')
        const enrollmentLog = await readFile(join(stateDirectory, 'controller.log'), 'utf8')
        expect(requests).toContainEqual({ path: '/api/otter/v1/enroll', status: 201 })
        await new Promise<void>((done) => {
          client!.once('close', () => done())
          client!.kill('SIGKILL')
        })
        const run = (await management('runs', {
          scannerID: scanner.scanner.id,
          profileID: profile.id,
        })) as { id: string }
        created.push({ collection: 'otter-runs', id: run.id })
        await Promise.race([
          startClient(url, false),
          expect
            .poll(
              async () => {
                saved = JSON.parse(
                  await readFile(join(directory, 'state', 'agent-state.json'), 'utf8'),
                )
                return saved.assignment?.phase
              },
              { timeout: 60_000 },
            )
            .toBe('terminal')
            .catch((error: unknown) => {
              const safeOutput = output
                .replaceAll(scanner.enrollmentToken, '[redacted token]')
                .replaceAll(saved.fileCredential?.credential || '\u0000', '[redacted credential]')
                .split('\n')
                .slice(-30)
                .join('\n')
              throw new Error(
                `${String(error)}\nIncoming: ${JSON.stringify(incomingPaths)}\nRequests: ${JSON.stringify(requests)}\n${safeOutput}`,
              )
            }),
        ])
        expect(saved.serverUrl).toBe(`${url}/`)
        expect(saved.scanner).toMatchObject({ id: scanner.scanner.id, site: site.id })
        expect(saved.assignment?.id).toBe(run.id)
        expect(await readFile(join(stateDirectory, 'previous-run.otserver.json'), 'utf8')).toBe(
          'retained previous export',
        )
        expect(
          requests.some(
            ({ path }) => path.includes('previous-run') || path.includes('previous-import'),
          ),
        ).toBe(false)
        expect(saved.assignment?.importId).toBeTruthy()
        const finished = await payload.findByID({ collection: 'otter-runs', id: run.id, depth: 0 })
        expect(finished).toMatchObject({ status: 'completed', import: saved.assignment!.importId })
        const imported = await payload.findByID({
          collection: 'asset-imports',
          id: saved.assignment!.importId!,
          depth: 0,
        })
        expect(imported).toMatchObject({
          status: 'completed',
          source: 'otserver-otter',
          site: site.id,
          scanner: scanner.scanner.id,
          otterRun: run.id,
          executionMode: 'sync',
        })
        expect(requests).toContainEqual({ path: '/api/otter/v1/enroll', status: 201 })
        expect(requests).toContainEqual({ path: '/api/asset-imports', status: 201 })
        for (const action of ['start', 'heartbeat', 'finish'])
          expect(requests).toContainEqual({
            path: `/api/otter/v1/runs/${run.id}/${action}`,
            status: 200,
          })
        const exported = JSON.parse(
          await readFile(join(directory, 'state', `${run.id}.otserver.json`), 'utf8'),
        )
        expect(exported).toMatchObject({ format: 'otserver-scan', schemaVersion: 2, devices: [] })
        expect(await readFile(join(stateDirectory, 'controller.log'), 'utf8')).toBe(enrollmentLog)
        await new Promise<void>((done) => {
          client!.once('close', () => done())
          client!.kill('SIGKILL')
        })
        if (format === 'http') {
          const selfReportMAC = interfaces[0].addresses.find((address) =>
            /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(address),
          )
          await payload.update({
            collection: 'otter-profiles',
            id: profile.id,
            overrideAccess: false,
            user,
            data: {
              configuration: {
                ...profile.configuration,
                sourceMac: selfReportMAC ?? '00:00:00:00:00:00',
                selfReport: true,
              },
            },
          })
          const selfRun = (await management('runs', {
            scannerID: scanner.scanner.id,
            profileID: profile.id,
          })) as { id: string }
          created.push({ collection: 'otter-runs', id: selfRun.id })
          await Promise.race([
            startClient(url, false),
            expect
              .poll(
                async () => {
                  const state = JSON.parse(
                    await readFile(join(directory, 'state', 'agent-state.json'), 'utf8'),
                  )
                  return state.assignment?.id === selfRun.id ? state.assignment?.phase : undefined
                },
                { timeout: 60_000 },
              )
              .toBe('terminal'),
          ])
          const selfExport = JSON.parse(
            await readFile(join(directory, 'state', `${selfRun.id}.otserver.json`), 'utf8'),
          )
          expect(selfExport).toMatchObject({ format: 'otserver-scan', schemaVersion: 2 })
          const selfAssignment = await payload.findByID({
            collection: 'otter-runs',
            id: selfRun.id,
            depth: 0,
          })
          expect(selfAssignment).toMatchObject({ status: 'completed', import: expect.any(String) })
          const selfImport = await payload.findByID({
            collection: 'asset-imports',
            id: String(selfAssignment.import),
            depth: 0,
          })
          expect(selfImport).toMatchObject({ status: 'completed', otterRun: selfRun.id })
          const selfObservations = await payload.find({
            collection: 'asset-observations',
            depth: 0,
            where: { import: { equals: selfImport.id }, source: { equals: 'self-report' } },
          })
          expect(selfObservations.totalDocs).toBe(1)
          const [storedSelfReport] = selfObservations.docs
          expect(storedSelfReport).toMatchObject({ quality: 'high', site: site.id })
          const selfAssets = await payload.find({
            collection: 'assets',
            depth: 0,
            pagination: false,
            where: { site: { equals: site.id } },
          })
          expect(selfExport.devices.length + selfExport.unresolved.length).toBe(1)
          const [selfDevice] = selfExport.devices
          const wireSelfReport = selfDevice ? selfDevice.observations[0] : selfExport.unresolved[0]
          expect(wireSelfReport).toMatchObject({ source: 'self-report' })
          if (selfDevice) {
            expect(selfDevice.observations).toHaveLength(1)
            expect(selfAssets.docs).toHaveLength(1)
            expect(selfAssets.docs[0]).toMatchObject({
              macAddress: selfDevice.macAddress,
              osAccuracy: 100,
              protocols: expect.arrayContaining(['self-report']),
              status: 'online',
            })
            expect(selfAssets.docs[0].operatingSystem).toBeTruthy()
            expect(storedSelfReport.asset).toBe(selfAssets.docs[0].id)
          } else {
            expect(wireSelfReport).not.toHaveProperty('macAddress')
            expect(selfExport.warnings).toContain(
              'self-report could not determine a non-loopback unicast MAC address; recorded host observation as unresolved.',
            )
            expect(selfAssets.docs).toHaveLength(0)
            expect(storedSelfReport.asset).toBeFalsy()
            expect(selfImport.unresolved).toEqual([
              {
                observationID: storedSelfReport.id,
                observedAt: wireSelfReport.observedAt,
                source: 'self-report',
              },
            ])
          }
          const reportedInventory = wireSelfReport.raw?.microOtterInventory
          expect(validateMicroOtterInventoryV1(reportedInventory)).toMatchObject({ valid: true })
          expect(storedSelfReport.raw).toMatchObject({ microOtterInventory: reportedInventory })
          await new Promise<void>((done) => {
            client!.once('close', () => done())
            client!.kill('SIGKILL')
          })
          await payload.update({
            collection: 'otter-profiles',
            id: profile.id,
            overrideAccess: false,
            user,
            data: {
              configuration: { ...profile.configuration, selfReport: false },
            },
          })
        }
        if (format === 'http' && process.env.MICRO_OTTER_BIN) {
          expect(enrolledScanner.capabilities).toContain('micro-otter-v1')
          const remoteBinary = resolve(process.env.MICRO_OTTER_BIN)
          const adapter = Object.values(networkInterfaces())
            .flat()
            .find((entry) => entry?.family === 'IPv4' && !entry.internal)
          if (!adapter)
            throw new Error('The Micro-Otter lab requires a local non-loopback IPv4 adapter.')
          const target = adapter.address
          const reservePort = createServer()
          await new Promise<void>((done, fail) =>
            reservePort.once('error', fail).listen(0, target, done),
          )
          const { port } = reservePort.address() as { port: number }
          await new Promise<void>((done, fail) =>
            reservePort.close((error) => (error ? fail(error) : done())),
          )
          const remoteConfig = join(directory, 'micro-otter.json')
          const remoteData = join(directory, 'micro-otter')
          const passwordFile = join(directory, 'micro-otter-password')
          const password = randomBytes(32).toString('hex')
          const username = 'managed-inventory'
          const serial = `descriptive-${randomUUID()}`
          await writeFile(passwordFile, `${password}\n`, { mode: 0o600 })
          await writeFile(
            remoteConfig,
            JSON.stringify({
              config_version: 1,
              server: { listen_addresses: [target], port, allowed_networks: [`${target}/32`] },
              authentication: { mode: 'password', username, password_file: passwordFile },
              collection: {
                hardware: { enabled: false, interval_seconds: 3600 },
                software: { enabled: false, interval_seconds: 3600 },
              },
              overrides: { 'identity.serial_number': { type: 'static', value: serial } },
            }),
            { mode: 0o600 },
          )
          const remoteArgs = ['--config', remoteConfig, '--data-dir', remoteData]
          microOtter = spawn(remoteBinary, [...remoteArgs, 'serve'], {
            env: { ...process.env, RUST_LOG: 'info', NO_COLOR: '1' },
          })
          let remoteOutput = ''
          microOtter.stdout!.on('data', (chunk) => {
            remoteOutput += chunk.toString()
          })
          microOtter.stderr!.on('data', (chunk) => {
            remoteOutput += chunk.toString()
          })
          await Promise.race([
            new Promise<never>((_, reject) => {
              microOtter!.once('error', reject)
              microOtter!.once('close', (code) =>
                reject(new Error(`Micro-Otter exited (${code}): ${remoteOutput}`)),
              )
            }),
            expect
              .poll(() => remoteOutput, { timeout: 30_000 })
              .toContain('PQ-HTTPS listener bound'),
          ])
          const fingerprint = execFileSync(
            remoteBinary,
            [...remoteArgs, 'certificate', 'fingerprint'],
            { encoding: 'utf8', timeout: 15_000 },
          )
            .trim()
            .replaceAll(':', '')
          expect(fingerprint).toMatch(/^[a-f0-9]{64}$/i)
          const agentID = (await readFile(join(remoteData, 'agent-id'), 'utf8')).trim()

          const credentialsPath = `profiles/${profile.id}/credentials`
          const { revision } = await management(credentialsPath)
          const unusedKey = testMicroOtterKey()
          const updated = await management(credentialsPath, {
            action: 'add',
            revision,
            credentials: {
              microOtterCredentials: [
                {
                  authMode: 'mtls_pq',
                  clientCertPem: testMicroOtterCertificate,
                  clientKeyPem: unusedKey,
                },
                { authMode: 'password', username, password },
              ],
            },
          })
          const secrets = [password, unusedKey.split('\n')[1]]
          for (const secret of secrets) expect(JSON.stringify(updated)).not.toContain(secret)

          const runRemote = async (pin: string, authMode: 'password' | 'none') => {
            await payload.update({
              collection: 'otter-profiles',
              id: profile.id,
              overrideAccess: false,
              user,
              data: {
                configuration: {
                  ...profile.configuration,
                  targets: [target, '192.0.2.1'],
                  passiveEnabled: false,
                  selfReport: false,
                  microOtter: true,
                  microOtterAuthMode: authMode,
                  microOtterPort: port,
                  microOtterTargets: [target],
                  microOtterPinnedFingerprints: { [target]: pin },
                },
              },
            })
            const remoteRun = (await management('runs', {
              scannerID: scanner.scanner.id,
              profileID: profile.id,
            })) as { id: string }
            created.push({ collection: 'otter-runs', id: remoteRun.id })
            await Promise.race([
              startClient(url, false),
              expect
                .poll(
                  async () => {
                    const state = JSON.parse(
                      await readFile(join(stateDirectory, 'agent-state.json'), 'utf8'),
                    )
                    return state.assignment?.id === remoteRun.id
                      ? state.assignment?.phase
                      : undefined
                  },
                  { timeout: 25_000 },
                )
                .toBe('terminal'),
            ])
            const state = JSON.parse(
              await readFile(join(stateDirectory, 'agent-state.json'), 'utf8'),
            )
            const exported = await readFile(
              join(stateDirectory, `${remoteRun.id}.otserver.json`),
              'utf8',
            )
            const logs = await readFile(join(stateDirectory, 'controller.log'), 'utf8')
            for (const secret of secrets) {
              expect(exported).not.toContain(secret)
              expect(logs).not.toContain(secret)
              expect(output).not.toContain(secret)
            }
            expect(microOtterAssignments.get(remoteRun.id)).toEqual(
              authMode === 'password'
                ? [{ mode: 'password', fields: ['authMode', 'password', 'username'] }]
                : [],
            )
            await new Promise<void>((done) => {
              client!.once('close', () => done())
              client!.kill('SIGKILL')
            })
            expect(state.assignment?.importId).toBeTruthy()
            microOtterUploads++
            const savedImport = await payload.findByID({
              collection: 'asset-imports',
              id: state.assignment.importId,
              depth: 0,
            })
            expect(savedImport).toMatchObject({
              status: 'completed',
              site: site.id,
              scanner: scanner.scanner.id,
              otterRun: remoteRun.id,
            })
            const { docs: observations } = await payload.find({
              collection: 'asset-observations',
              depth: 0,
              where: { import: { equals: savedImport.id }, source: { equals: 'micro-otter' } },
            })
            return { observations, exported: JSON.parse(exported) }
          }

          const success = await runRemote(fingerprint, 'password')
          expect(success.exported.warnings.join('\n')).not.toContain('192.0.2.1')
          expect(success.observations).toHaveLength(1)
          const [observation] = success.observations
          expect(observation).toMatchObject({
            site: site.id,
            quality: 'high',
            raw: {
              authMode: 'password',
              trustMode: 'pin',
              microOtterInventory: { schema_version: 1, agent: { id: agentID } },
            },
          })
          expect(observation.raw).not.toHaveProperty('serialClaim')
          const asset = await payload.findByID({
            collection: 'assets',
            id: String(observation.asset),
            depth: 0,
          })
          expect(asset).toMatchObject({
            site: site.id,
            serialNumber: serial,
            protocols: expect.arrayContaining(['micro-otter']),
          })
          const bindings = await payload.find({
            collection: 'service-bindings',
            depth: 0,
            where: { asset: { equals: asset.id }, protocol: { equals: 'micro-otter' } },
          })
          expect(bindings.docs).toMatchObject([
            { site: site.id, address: target, transport: 'tcp', port, source: 'micro-otter' },
          ])
          expect(
            (
              await payload.count({
                collection: 'asset-identifiers',
                where: { asset: { equals: asset.id } },
              })
            ).totalDocs,
          ).toBe(0)

          for (const [pin, mode, stage] of [
            ['0'.repeat(64), 'password', 'tls'],
            [fingerprint, 'none', 'authenticate'],
          ] as const) {
            const rejected = await runRemote(pin, mode)
            expect(rejected.observations).toHaveLength(0)
            expect(rejected.exported.devices).toHaveLength(0)
            expect(rejected.exported.warnings.join('\n')).toContain(`stage=${stage}`)
          }
        }
        await payload.update({
          collection: 'otter-profiles',
          id: profile.id,
          overrideAccess: false,
          user,
          data: {
            configuration: { ...profile.configuration, interface: `missing-${randomUUID()}` },
          },
        })
        const failedRun = (await management('runs', {
          scannerID: scanner.scanner.id,
          profileID: profile.id,
        })) as { id: string }
        created.push({ collection: 'otter-runs', id: failedRun.id })
        const requestCount = requests.length
        await Promise.race([
          startClient(url, false),
          expect
            .poll(
              () =>
                requests
                  .slice(requestCount)
                  .some(({ path, status }) => path === '/api/otter/v1/poll' && status === 200),
              { timeout: 10_000 },
            )
            .toBe(true),
        ])
        expect(
          requests.filter(({ path, status }) => path === '/api/otter/v1/enroll' && status === 201),
        ).toHaveLength(1)
        const expectedUploads = (format === 'http' ? 2 : 1) + microOtterUploads
        expect(requests.filter(({ path }) => path === '/api/asset-imports')).toHaveLength(
          expectedUploads,
        )
        expect(
          requests.filter(({ path }) => path === `/api/otter/v1/runs/${run.id}/start`),
        ).toHaveLength(1)
        await expect
          .poll(
            async () => {
              const failed = await payload.findByID({
                collection: 'otter-runs',
                id: failedRun.id,
                depth: 0,
              })
              return { status: failed.status, message: failed.message }
            },
            { timeout: 15_000 },
          )
          .toEqual({
            status: 'failed',
            message: 'The selected network interface is not available on this scanner.',
          })
        // The run update can become visible before the finish handler returns its response.
        await expect
          .poll(() => requests, { timeout: 15_000 })
          .toContainEqual({
            path: `/api/otter/v1/runs/${failedRun.id}/finish`,
            status: 200,
          })
        expect(requests.filter(({ path }) => path === '/api/asset-imports')).toHaveLength(
          expectedUploads,
        )
        expect(output).not.toContain(scanner.enrollmentToken)
        expect(output).not.toContain(saved.fileCredential!.credential)
        const log = await readFile(join(stateDirectory, 'controller.log'), 'utf8')
        expect(log).toContain(enrollmentLog)
        expect(log).toContain(
          `ERROR Run ${failedRun.id} failed: The selected network interface is not available`,
        )
        expect(log).not.toContain(scanner.enrollmentToken)
        expect(log).not.toContain(saved.fileCredential!.credential)
        expect(log).not.toContain(' INFO ')
      } finally {
        if (microOtter && microOtter.exitCode === null && microOtter.signalCode === null) {
          const stopped = new Promise<void>((done) => microOtter!.once('close', () => done()))
          microOtter.kill('SIGKILL')
          await stopped
        }
        if (client && client.exitCode === null && client.signalCode === null) {
          const stopped = new Promise<void>((done) => client!.once('close', () => done()))
          client.kill('SIGKILL')
          await stopped
        }
        await new Promise<void>((done) => server.close(() => done()))
        const site = created.find((document) => document.collection === 'sites')
        if (site) {
          const imports = await payload.find({
            collection: 'asset-imports',
            pagination: false,
            where: { site: { equals: site.id } },
          })
          for (const imported of imports.docs) {
            await payload.delete({
              collection: 'asset-observations',
              overrideAccess: true,
              where: { import: { equals: imported.id } },
            })
            await payload.delete({ collection: 'asset-imports', id: imported.id })
          }
          const siteAssets = await payload.find({
            collection: 'assets',
            depth: 0,
            pagination: false,
            where: { site: { equals: site.id } },
          })
          for (const asset of siteAssets.docs)
            await payload.delete({ collection: 'assets', id: asset.id })
        }
        for (const document of created.reverse()) await payload.delete(document)
        await rm(directory, { recursive: true, force: true })
        if (oldURL === undefined) delete process.env.OTSERVER_PUBLIC_URL
        else process.env.OTSERVER_PUBLIC_URL = oldURL
        if (oldKey === undefined) delete process.env.OTSERVER_OTTER_ENCRYPTION_KEY
        else process.env.OTSERVER_OTTER_ENCRYPTION_KEY = oldKey
      }
    },
    180_000,
  )
})
