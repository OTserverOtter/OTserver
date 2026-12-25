import type { MigrateUpArgs } from '@payloadcms/db-mongodb'

import { writeMigrationAudit } from './20261013_130000_legacy_identity'

export async function up(args: MigrateUpArgs): Promise<void> {
  const { payload, session } = args
  const profiles = payload.db.collections['otter-profiles'].collection
  const missing = { 'configuration.noMdns': null }

  for await (const profile of profiles.find(
    { configuration: { $type: 'object' }, ...missing },
    {
      projection: { name: 1, site: 1, 'configuration.noMdns': 1 },
      session,
    },
  )) {
    const before = { noMdns: profile.configuration?.noMdns }
    const after = { noMdns: true }
    await profiles.updateOne(
      { _id: profile._id },
      { $set: { 'configuration.noMdns': true } },
      { session },
    )
    const subject = { id: String(profile._id), name: profile.name }
    await writeMigrationAudit(args, {
      before: { ...subject, configuration: before },
      after: { ...subject, configuration: after },
      siteID: profile.site ? String(profile.site) : undefined,
      targetCollection: 'otter-profiles',
    })
  }
}

export async function down(): Promise<void> {
  throw new Error('Otter mDNS defaults are not reversible; restore a database backup.')
}
