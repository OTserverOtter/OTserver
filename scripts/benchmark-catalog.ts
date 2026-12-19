import { createCatalogMatcher, metadataGroups } from '../src/metadata/catalog'

const manufacturers = Array.from({ length: 100 }, (_, i) => ({
  id: `vendor-${i}`,
  data: { name: `Vendor ${i}` },
  rules: { field: 'manufacturer', operator: 'equals', value: `Vendor ${i}` },
}))
const group = metadataGroups[0]
const devices = manufacturers.flatMap(({ id }) =>
  Array.from({ length: 100 }, (_, i) => ({
    id: `${id}-${i}`,
    manufacturer_id: id,
    device_type_id: group.id,
    data: { model: `Model ${i}`, device_type: group.name },
    rules: { field: 'model', operator: 'equals', value: `Model ${i}` },
  })),
)
const match = createCatalogMatcher({ manufacturers, devices, groups: [group] }, 'benchmark')

function run() {
  const start = performance.now()
  for (const { id, data } of manufacturers) {
    for (let i = 0; i < 100; i++) {
      const result = match({ vendor: data.name, model: `Model ${i}` })
      if (result.products.length !== 1 || result.products[0].id !== `${id}-${i}`)
        throw new Error(`Unexpected match for ${id}, model ${i}`)
    }
  }
  return Math.round(performance.now() - start)
}

run()
const samples = Array.from({ length: 5 }, run)
console.log({
  assets: devices.length,
  samplesMs: samples,
  medianMs: [...samples].sort((a, b) => a - b)[2],
})
