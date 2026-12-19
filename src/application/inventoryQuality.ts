import type { PaginatedDocs, Payload, PayloadRequest, TypedUser, Where } from 'payload'
import type { Asset, NetworkEndpoint, ServiceBinding, VirtualSystem } from '../payload-types'
import { dashboardAggregate } from './dashboardCache'
import {
  assessInventory,
  inventoryCustomMappings,
  inventoryPriorityFields,
  type InventoryFieldStatus,
} from '../domain/inventoryQuality'

type Options = {
  payload: Payload
  req?: PayloadRequest
  user?: TypedUser | null
  where?: Where
  includeDetails?: boolean
  includeVirtual?: boolean
}

const summaryFields = {
  assetClass: true,
  assetNumber: true,
  customFields: true,
  deviceAccounts: true,
  deviceLogging: true,
  hostname: true,
  inventoryNotApplicable: true,
  ipAddress: true,
  location: true,
  macAddress: true,
  manualTags: true,
  model: true,
  operatingSystem: true,
  protocols: true,
  supportedProtocols: true,
  vendor: true,
} as const

export type InventoryQualityRow = {
  asset: Asset | VirtualSystem
  assetClassName?: string
  conflictingMappings: string[]
  criticality: string[]
  endpoints: NetworkEndpoint[]
  equivalents: Record<string, string>
  kind: 'physical' | 'virtual'
  observedVlans: string[]
  services: (Pick<ServiceBinding, 'address' | 'transport' | 'port' | 'protocol'> & {
    id?: string | null
  })[]
  siteName?: string
  statuses: Record<(typeof inventoryPriorityFields)[number]['value'], InventoryFieldStatus>
}

export const inventoryQualityRows = (options: Options) => readInventory(options, false)

async function* readInventory(
  { payload, req, user, where, includeDetails, includeVirtual = true }: Options,
  summaryOnly: boolean,
) {
  const principal = req ? { req } : { user: user ?? undefined }
  const mappings = new Map<string, string[]>()
  let definitionAfter: string | undefined
  for (;;) {
    const definitions = await payload.find({
      collection: 'asset-fields',
      depth: 0,
      limit: 100,
      pagination: false,
      overrideAccess: false,
      ...principal,
      sort: 'id',
      where: {
        and: [
          { inventoryEquivalent: { exists: true } },
          ...(definitionAfter ? [{ id: { greater_than: definitionAfter } }] : []),
        ],
      },
    })
    for (const definition of definitions.docs) {
      if (!definition.inventoryEquivalent) continue
      const key = definition.inventoryEquivalent
      const ids = mappings.get(key) || []
      ids.push(String(definition.id))
      mappings.set(key, ids)
    }
    if (definitions.docs.length < 100) break
    definitionAfter = definitions.docs.at(-1)!.id
  }
  const statusesFor = (
    asset: Asset | VirtualSystem,
    criticality: string[],
    hasServices: boolean,
  ) => {
    const custom =
      asset.customFields &&
      typeof asset.customFields === 'object' &&
      !Array.isArray(asset.customFields)
        ? (asset.customFields as Record<string, unknown>)
        : {}
    const equivalents: Record<string, string> = {}
    const conflicts = new Set<string>()
    for (const { value } of inventoryCustomMappings) {
      const values = [
        ...new Set(
          (mappings.get(value) || []).flatMap((id) => {
            const item = custom[id]
            return (typeof item === 'string' && item.trim()) ||
              typeof item === 'number' ||
              typeof item === 'boolean'
              ? [String(item).trim()]
              : []
          }),
        ),
      ]
      if (values.length === 1) equivalents[value] = values[0]
      if (values.length > 1) conflicts.add(value)
    }
    const statuses = assessInventory(asset, criticality.length, hasServices, equivalents)
    for (const { value } of inventoryPriorityFields)
      if (conflicts.has(value) && statuses[value] !== 'recorded') statuses[value] = 'conflict'
    const conflictingMappings = inventoryCustomMappings
      .filter(({ value }) => conflicts.has(value))
      .map(({ label }) => label)
    return { conflictingMappings, equivalents, statuses }
  }
  const groups = await payload.find({
    collection: 'tag-groups',
    depth: 0,
    limit: 1,
    overrideAccess: false,
    ...principal,
    where: { systemKey: { equals: 'criticality' } },
  })
  const criticalityTags = new Map<string, string>()
  if (groups.docs[0]) {
    let after: string | undefined
    for (;;) {
      const tags = await payload.find({
        collection: 'tags',
        depth: 0,
        limit: 100,
        pagination: false,
        overrideAccess: false,
        ...principal,
        sort: 'id',
        where: {
          and: [
            { group: { equals: groups.docs[0].id } },
            { manual: { equals: true } },
            ...(after ? [{ id: { greater_than: after } }] : []),
          ],
        },
      })
      for (const tag of tags.docs) criticalityTags.set(String(tag.id), tag.name)
      if (tags.docs.length < 100) break
      after = tags.docs.at(-1)!.id
    }
  }
  const criticalityFor = (asset: Asset | VirtualSystem) =>
    [
      ...new Set(
        (asset.manualTags || []).map((tag) =>
          typeof tag === 'object' ? String(tag.id) : String(tag),
        ),
      ),
    ].flatMap((id) => {
      const name = criticalityTags.get(id)
      return name ? [name] : []
    })

  let after: string | undefined
  for (;;) {
    const page = (await payload.find({
      collection: 'assets',
      depth: 0,
      limit: 100,
      pagination: false,
      overrideAccess: false,
      ...principal,
      sort: 'id',
      ...(summaryOnly
        ? {
            select: {
              ...summaryFields,
              fieldProvenance: true,
              networkAddresses: true,
              networkMACs: true,
            },
          }
        : {}),
      where: {
        and: [
          { lifecycle: { not_in: ['merged', 'replaced', 'retired'] } },
          ...(where ? [where] : []),
          ...(after ? [{ id: { greater_than: after } }] : []),
        ],
      },
    })) as PaginatedDocs<Asset>
    if (!page.docs.length) break
    const siteNames = new Map<string, string>()
    const classNames = new Map<string, string>()
    const endpoints = new Map<string, NetworkEndpoint[]>()
    const observedPorts = new Map<
      string,
      Map<string, { observedAt: string; label: string; vlans: number[] }>
    >()
    if (includeDetails && !summaryOnly) {
      const sites = await payload.find({
        collection: 'sites',
        depth: 0,
        limit: 100,
        pagination: false,
        overrideAccess: false,
        ...principal,
        where: {
          id: { in: page.docs.map(({ site }) => (typeof site === 'object' ? site.id : site)) },
        },
      })
      for (const site of sites.docs) siteNames.set(String(site.id), site.path || site.name)
      const classes = await payload.find({
        collection: 'asset-classes',
        depth: 0,
        limit: 100,
        pagination: false,
        overrideAccess: false,
        ...principal,
        where: {
          id: {
            in: page.docs.map(({ assetClass }) =>
              typeof assetClass === 'object' ? assetClass.id : assetClass,
            ),
          },
        },
      })
      for (const assetClass of classes.docs) classNames.set(String(assetClass.id), assetClass.name)
      let endpointAfter: string | undefined
      for (;;) {
        const result = await payload.find({
          collection: 'network-endpoints',
          depth: 0,
          limit: 100,
          pagination: false,
          overrideAccess: false,
          ...principal,
          sort: 'id',
          where: {
            and: [
              { asset: { in: page.docs.map(({ id }) => id) } },
              { endedAt: { exists: false } },
              ...(endpointAfter ? [{ id: { greater_than: endpointAfter } }] : []),
            ],
          },
        })
        for (const endpoint of result.docs) {
          const id = typeof endpoint.asset === 'object' ? endpoint.asset?.id : endpoint.asset
          if (id) {
            const items = endpoints.get(String(id)) || []
            items.push(endpoint)
            endpoints.set(String(id), items)
          }
        }
        if (result.docs.length < 100) break
        endpointAfter = result.docs.at(-1)!.id
      }
      let observationAfter: string | undefined
      for (;;) {
        const result = await payload.find({
          collection: 'asset-observations',
          depth: 0,
          limit: 100,
          pagination: false,
          overrideAccess: false,
          ...principal,
          sort: 'id',
          select: { asset: true, ports: true, observedAt: true, source: true },
          where: {
            and: [
              { asset: { in: page.docs.map(({ id }) => id) } },
              { ports: { exists: true } },
              ...(observationAfter ? [{ id: { greater_than: observationAfter } }] : []),
            ],
          },
        })
        for (const observation of result.docs) {
          const id =
            typeof observation.asset === 'object' ? observation.asset?.id : observation.asset
          if (!id || !Array.isArray(observation.ports)) continue
          const ports = observedPorts.get(String(id)) || new Map()
          for (const entry of observation.ports) {
            if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue
            const port = entry as Record<string, unknown>
            const key = typeof port.key === 'string' ? port.key : ''
            if (!key) continue
            const source = typeof port.source === 'string' ? port.source : observation.source
            const portKey = `${source}:${key}`
            if ((ports.get(portKey)?.observedAt || '') >= observation.observedAt) continue
            const vlans = Array.isArray(port.vlans)
              ? port.vlans.filter(
                  (vlan): vlan is number => Number.isInteger(vlan) && vlan >= 0 && vlan <= 4095,
                )
              : []
            const label = typeof port.portId === 'string' ? port.portId : key
            ports.set(portKey, {
              observedAt: observation.observedAt,
              label: `${label} (${source})`,
              vlans,
            })
          }
          observedPorts.set(String(id), ports)
        }
        if (result.docs.length < 100) break
        observationAfter = result.docs.at(-1)!.id
      }
    }
    const services = new Map<string, ServiceBinding[]>()
    const assetsWithServices = new Set<string>()
    let serviceAfter: string | undefined
    for (;;) {
      const bindings = await payload.find({
        collection: 'service-bindings',
        depth: 0,
        limit: 100,
        pagination: false,
        overrideAccess: false,
        ...principal,
        sort: 'id',
        ...(summaryOnly ? { select: { asset: true } } : {}),
        where: {
          and: [
            { asset: { in: page.docs.map(({ id }) => id) } },
            { endedAt: { exists: false } },
            ...(serviceAfter ? [{ id: { greater_than: serviceAfter } }] : []),
          ],
        },
      })
      for (const binding of bindings.docs) {
        const id = typeof binding.asset === 'object' ? binding.asset?.id : binding.asset
        if (id) {
          if (summaryOnly) assetsWithServices.add(String(id))
          else {
            const items = services.get(String(id)) || []
            items.push(binding as ServiceBinding)
            services.set(String(id), items)
          }
        }
      }
      if (bindings.docs.length < 100) break
      serviceAfter = bindings.docs.at(-1)!.id
    }
    for (const asset of page.docs) {
      const criticality = criticalityFor(asset)
      const assetServices = services.get(String(asset.id)) || []
      const site = typeof asset.site === 'object' ? asset.site.id : asset.site
      const assetClass =
        typeof asset.assetClass === 'object' ? asset.assetClass.id : asset.assetClass
      const { conflictingMappings, equivalents, statuses } = statusesFor(
        asset,
        criticality,
        summaryOnly ? assetsWithServices.has(String(asset.id)) : assetServices.length > 0,
      )
      yield {
        asset,
        assetClassName: classNames.get(String(assetClass)),
        conflictingMappings,
        criticality,
        endpoints: endpoints.get(String(asset.id)) || [],
        equivalents,
        kind: 'physical',
        observedVlans: [...(observedPorts.get(String(asset.id))?.values() || [])].flatMap(
          ({ label, observedAt, vlans }) =>
            vlans.map((vlan) => `${label}, observed ${observedAt}: ${vlan}`),
        ),
        services: assetServices,
        siteName: siteNames.get(String(site)),
        statuses,
      } satisfies InventoryQualityRow
    }
    if (page.docs.length < 100) break
    after = page.docs.at(-1)!.id
  }

  if (!includeVirtual) return
  after = undefined
  for (;;) {
    const page = (await payload.find({
      collection: 'virtual-systems',
      depth: 0,
      limit: 100,
      pagination: false,
      overrideAccess: false,
      ...principal,
      sort: 'id',
      ...(summaryOnly ? { select: { ...summaryFields, services: true } } : {}),
      where: {
        and: [
          { lifecycle: { not_equals: 'retired' } },
          ...(where ? [where] : []),
          ...(after ? [{ id: { greater_than: after } }] : []),
        ],
      },
    })) as PaginatedDocs<VirtualSystem>
    if (!page.docs.length) break
    const siteNames = new Map<string, string>()
    const classNames = new Map<string, string>()
    if (includeDetails && !summaryOnly) {
      const sites = await payload.find({
        collection: 'sites',
        depth: 0,
        limit: 100,
        pagination: false,
        overrideAccess: false,
        ...principal,
        where: {
          id: { in: page.docs.map(({ site }) => (typeof site === 'object' ? site.id : site)) },
        },
      })
      for (const site of sites.docs) siteNames.set(String(site.id), site.path || site.name)
      const classIDs = page.docs.flatMap(({ assetClass }) =>
        assetClass ? [typeof assetClass === 'object' ? assetClass.id : assetClass] : [],
      )
      if (classIDs.length) {
        const classes = await payload.find({
          collection: 'asset-classes',
          depth: 0,
          limit: 100,
          pagination: false,
          overrideAccess: false,
          ...principal,
          where: { id: { in: classIDs } },
        })
        for (const assetClass of classes.docs)
          classNames.set(String(assetClass.id), assetClass.name)
      }
    }
    for (const asset of page.docs) {
      const criticality = criticalityFor(asset)
      const site = typeof asset.site === 'object' ? asset.site.id : asset.site
      const assetClass =
        typeof asset.assetClass === 'object' ? asset.assetClass?.id : asset.assetClass
      const { conflictingMappings, equivalents, statuses } = statusesFor(
        asset,
        criticality,
        Boolean(asset.services?.length),
      )
      yield {
        asset,
        assetClassName: classNames.get(String(assetClass)),
        conflictingMappings,
        criticality,
        endpoints: [],
        equivalents,
        kind: 'virtual',
        observedVlans: [],
        services: asset.services || [],
        siteName: siteNames.get(String(site)),
        statuses,
      } satisfies InventoryQualityRow
    }
    if (page.docs.length < 100) break
    after = page.docs.at(-1)!.id
  }
}

type InventoryQualitySummary = {
  assets: number
  documented: number
  total: number
  percentage: number | null
  unresolved: Record<(typeof inventoryPriorityFields)[number]['value'], number>
}

export const inventoryQualitySummary = async (options: Options): Promise<InventoryQualitySummary> =>
  dashboardAggregate(
    options,
    ['inventory-quality', options.where ?? null, options.includeDetails, options.includeVirtual],
    async (req) => {
      let assets = 0
      let documented = 0
      const unresolved = Object.fromEntries(
        inventoryPriorityFields.map(({ value }) => [value, 0]),
      ) as Record<(typeof inventoryPriorityFields)[number]['value'], number>
      for await (const { statuses } of readInventory(req ? { ...options, req } : options, true)) {
        assets++
        for (const { value } of inventoryPriorityFields) {
          if (statuses[value] === 'recorded' || statuses[value] === 'not-applicable') documented++
          else unresolved[value]++
        }
      }
      const summary: InventoryQualitySummary = {
        assets,
        documented,
        total: assets * inventoryPriorityFields.length,
        percentage: assets
          ? Math.round((100 * documented) / (assets * inventoryPriorityFields.length))
          : null,
        unresolved,
      }
      return summary
    },
  )
