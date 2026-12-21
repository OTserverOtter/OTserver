import type { MigrateUpArgs } from '@payloadcms/db-mongodb'

import { writeMigrationAudit } from './20261013_130000_legacy_identity'

export async function up(args: MigrateUpArgs): Promise<void> {
  const { payload, session } = args
  const profiles = payload.db.collections['otter-profiles'].collection

  for await (const profile of profiles.find(
    {
      configuration: { $type: 'object' },
    },
    { projection: { name: 1, site: 1, configuration: 1 }, session },
  )) {
    const configuration = profile.configuration as Record<string, unknown>
    const endpoints = Array.isArray(configuration.melsecEndpoints)
      ? configuration.melsecEndpoints
      : []
    const set: Record<string, unknown> = {}
    const unset: Record<string, ''> = {}

    if (!Object.hasOwn(configuration, 'melsecEndpoints')) set['configuration.melsecEndpoints'] = []
    if (configuration.melsec !== true) {
      if (endpoints.length === 0) {
        if (configuration.noMelsec !== true) set['configuration.noMelsec'] = true
        if (configuration.melsec === false) unset['configuration.melsec'] = ''
      } else if (configuration.melsec === undefined) {
        set['configuration.melsec'] = false
      }
    }

    const update: { $set?: Record<string, unknown>; $unset?: Record<string, ''> } = {}
    if (Object.keys(set).length) update.$set = set
    if (Object.keys(unset).length) update.$unset = unset
    if (!update.$set && !update.$unset) continue
    await profiles.updateOne({ _id: profile._id }, update, { session })
    const before = Object.fromEntries(
      ['melsec', 'melsecEndpoints', 'noMelsec']
        .filter((field) => Object.hasOwn(configuration, field))
        .map((field) => [field, configuration[field]]),
    )
    const after = {
      ...before,
      ...Object.fromEntries(
        Object.entries(set).map(([field, value]) => [field.replace('configuration.', ''), value]),
      ),
    }
    for (const field of Object.keys(unset)) delete after[field.replace('configuration.', '')]
    await writeMigrationAudit(args, {
      before: { id: String(profile._id), name: profile.name, configuration: before },
      after: { id: String(profile._id), name: profile.name, configuration: after },
      siteID: profile.site ? String(profile.site) : undefined,
      targetCollection: 'otter-profiles',
    })
  }
}

export async function down(): Promise<void> {
  throw new Error('Otter MELSEC defaults are not reversible; restore a database backup.')
}
