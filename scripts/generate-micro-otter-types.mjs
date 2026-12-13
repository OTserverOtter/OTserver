import { readFile, writeFile } from 'node:fs/promises'
import { compile } from 'json-schema-to-typescript'

const source = 'otserver-otter/micro-otter/contracts/inventory-v1.schema.json'
const schema = JSON.parse(await readFile(new URL(`../${source}`, import.meta.url), 'utf8'))
// The contract permits any JSON value here; the generator infers an object from the description.
schema.$defs.overrides.additionalProperties.properties.original_value.tsType = 'unknown'
const types = await compile(
  { ...schema, title: 'MicroOtterInventoryV1' },
  'MicroOtterInventoryV1',
  {
    bannerComment: `// Generated from ${source}. Run pnpm generate:micro-otter-types.`,
    style: {
      bracketSpacing: true,
      printWidth: 100,
      semi: false,
      singleQuote: true,
      trailingComma: 'all',
    },
  },
)
await writeFile(
  new URL('../src/importers/microOtterInventory.generated.ts', import.meta.url),
  types,
)
