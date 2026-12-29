// Optional migration tool. Run only in a trusted Smithers source checkout.
// The loader evaluates TypeScript declarations. The resulting manifest is
// sufficient for inspection, not for building or scheduling targets.
import { lstatSync, realpathSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { pathToFileURL } from "node:url"

const usage = "Usage: node export_target_manifest.mjs OUTPUT.json\nRun in the root of a trusted, installed Smithers source checkout."

export async function snapshot(index, metadata, effectiveKinds) {
  const rows = index.targets()
  const packages = new Map()
  const targets = new Map()
  for (const { label, packagePath, key, target } of rows) {
    if (label !== `//${packagePath}:${key}` || targets.has(label)) {
      throw Error(`Invalid or duplicate label: ${label}`)
    }
    const info = metadata(target)
    if (info.target === "Repo.Target") throw Error(`External repository target: ${label}`)
    if (!packages.has(packagePath)) packages.set(packagePath, { path: packagePath, targets: [] })
    const entry = { name: key, rule: info.target, kinds: await effectiveKinds(target) }
    if (info.summary !== undefined) entry.summary = info.summary
    if (info.featured) entry.featured = true
    packages.get(packagePath).targets.push(entry)
    targets.set(label, entry)
  }
  // Let the workspace classify edges and flatten private helper targets.
  for (const { from, to, kind } of index.edges(rows)) {
    if (!targets.has(from) || !targets.has(to) || !["data", "gates", "services"].includes(kind)) {
      throw Error(`Unsupported edge: ${from} -${kind}-> ${to}`)
    }
    const entry = targets.get(from)
    entry.dependencies ??= []
    entry.dependencies.push({ pattern: to, kind })
  }
  return { version: 1, packages: [...packages.values()] }
}

async function load(root) {
  const resolverUrl = pathToFileURL(join(root, "packages/smithers/build/build-cli/src/effect-resolution.js"))
  const { importDeclarationModule } = await import(resolverUrl.href)
  // Use the CLI's own module namespace so declarations and rules share one
  // Effect instance. The virtual module never appears in workspace discovery.
  const api = await importDeclarationModule(
    new URL("native-export.mjs", resolverUrl).href,
    resolverUrl.href,
    `export { openPackageIndex } from "./Cli.ts"
     export { metadata } from "@smthrs/targets/Target"
     export { resolver, effectiveKinds } from "./RepoResolution.ts"`
  )
  const index = await api.openPackageIndex({ workspace: root })
  if (realpathSync(index.root) !== root) throw Error("Run at the declared workspace root")
  const resolution = api.resolver(index, process.env)
  return snapshot(index, api.metadata, target => api.effectiveKinds(resolution, target))
}

async function main(args) {
  if (args.length === 1 && args[0] === "--help") return console.log(usage)
  if (args.length !== 1 || !args[0] || args[0].startsWith("-")) throw Error(usage)
  const [output] = args
  if (lstatSync(output, { throwIfNoEntry: false })) throw Error(`Output already exists: ${output}`)
  const manifest = await load(realpathSync("."))
  const json = JSON.stringify(manifest) + "\n"
  if (Buffer.byteLength(json) > 4 * 1024 * 1024) throw Error("Manifest exceeds the native 4 MiB limit")
  writeFileSync(output, json, { flag: "wx", mode: 0o600 })
}

if (import.meta.main) {
  await main(process.argv.slice(2)).catch(error => {
    console.error(error.message)
    process.exitCode = 1
  })
}
