import type { MigrateUpArgs } from '@payloadcms/db-mongodb'

import { writeMigrationAudit } from './20261013_130000_legacy_identity'

export async function up(args: MigrateUpArgs): Promise<void> {
  const { payload, session } = args
  const profiles = payload.db.collections['otter-profiles'].collection

  for await (const profile of profiles.find(
    {
      configuration: { $type: 'object' },
      'configuration.melsec': { $exists: true },
    },
    { projection: { name: 1, site: 1, configuration: 1 }, session },
  )) {
    const configuration = profile.configuration as Record<string, unknown>
    const endpoints = Array.isArray(configuration.melsecEndpoints)
      ? configuration.melsecEndpoints
      : []
    const set: Record<string, unknown> = {}
    const unset: Record<string, ''> = { 'configuration.melsec': '' }

    if (
      configuration.melsec === false &&
      configuration.noMelsec !== true &&
      endpoints.length === 0
    ) {
      set['configuration.noMelsec'] = true
    }

    const update: { $set?: Record<string, unknown>; $unset: Record<string, ''> } = { $unset: unset }
    if (Object.keys(set).length) update.$set = set
    await profiles.updateOne({ _id: profile._id }, update, { session })

    const before = Object.fromEntries(
      ['melsec', 'melsecEndpoints', 'noMelsec']
        .filter((field) => Object.hasOwn(configuration, field))
        .map((field) => [field, configuration[field]]),
    )
    const after: Record<string, unknown> = {
      ...before,
      ...Object.fromEntries(
        Object.entries(set).map(([field, value]) => [field.replace('configuration.', ''), value]),
      ),
    }
    delete after.melsec
    await writeMigrationAudit(args, {
      before: { id: String(profile._id), name: profile.name, configuration: before },
      after: { id: String(profile._id), name: profile.name, configuration: after },
      siteID: profile.site ? String(profile.site) : undefined,
      targetCollection: 'otter-profiles',
    })
  }
}

export async function down(): Promise<void> {
  throw new Error(
    'Otter MELSEC single-toggle migration is not reversible; restore a database backup.',
  )
}
