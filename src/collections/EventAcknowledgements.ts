import type { Access, CollectionConfig, CollectionSlug } from 'payload'
import { getAuthorization } from '../access/authorization'

const canReadAcknowledgements: Access = async ({ req }) => {
  if (
    !req.user ||
    req.user.collection !== 'users' ||
    typeof req.context.otterScannerID === 'string'
  )
    return false
  const authorization = await getAuthorization(req)
  return authorization.isAdmin ? true : { user: { equals: req.user.id } }
}

export const EventAcknowledgements: CollectionConfig = {
  slug: 'event-acknowledgements',
  labels: { singular: 'Event acknowledgement', plural: 'Event acknowledgements' },
  access: {
    create: () => false,
    delete: () => false,
    read: canReadAcknowledgements,
    update: () => false,
  },
  admin: {
    hidden: true,
    useAsTitle: 'ackKey',
  },
  disableBulkDelete: true,
  disableBulkEdit: true,
  fields: [
    {
      name: 'event',
      type: 'relationship',
      relationTo: 'events' as CollectionSlug,
      required: true,
      index: true,
      maxDepth: 0,
    },
    {
      name: 'user',
      type: 'relationship',
      relationTo: 'users',
      required: true,
      index: true,
      maxDepth: 0,
    },
    {
      name: 'ackKey',
      type: 'text',
      required: true,
      unique: true,
      admin: { hidden: true },
    },
    {
      name: 'acknowledgedAt',
      type: 'date',
      required: true,
      index: true,
      defaultValue: () => new Date().toISOString(),
    },
  ],
  indexes: [{ fields: ['user', 'event'] }],
  lockDocuments: false,
}
