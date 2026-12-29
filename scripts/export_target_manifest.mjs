// Optional migration tool. Run only in a trusted Smithers source checkout.
// The loader evaluates TypeScript declarations. The resulting manifest is
// sufficient for inspection, not for building or scheduling targets.
import { lstatSync, realpathSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { pathToFileURL } from "node:url"

const usage = "Usage: node export_target_manifest.mjs [--include-owners] OUTPUT.json\nRun in the root of a trusted, installed Smithers source checkout."

export async function snapshot(index, metadata, effectiveKinds, owners) {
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
  const manifest = { version: 1, packages: [...packages.values()] }
  if (owners === undefined) return manifest

  // Targetless ancestors can still supply owners or stop inheritance. Keep
  // policy matching and private dependency traversal in the source index.
  const ownership = {
    workspaceOwners: index.workspace.owners?.owners ?? [],
    packages: index.packages().map(path => {
      const declaration = index.ownersOf(path)
      return {
        path,
        owners: declaration?.owners ?? [],
        noparent: declaration?.noparent ?? false,
        agentPolicy: owners.agentPolicyOf(index, path === "" ? "PACKAGE.ts" : `${path}/PACKAGE.ts`),
        upstream: owners.upstreamPackages(index, path),
      }
    }),
  }
  return { ...manifest, version: 2, ownership }
}

async function load(root, includeOwners) {
  const resolverUrl = pathToFileURL(join(root, "packages/smithers/build/build-cli/src/effect-resolution.js"))
  const { importDeclarationModule } = await import(resolverUrl.href)
  // Use the CLI's own module namespace so declarations and rules share one
  // Effect instance. The virtual module never appears in workspace discovery.
  const api = await importDeclarationModule(
    new URL("native-export.mjs", resolverUrl).href,
    resolverUrl.href,
    `export { openPackageIndex } from "./Cli.ts"
     export { metadata } from "@smthrs/targets/Target"
     export { resolver, effectiveKinds } from "./RepoResolution.ts"
     ${includeOwners ? 'export * as owners from "./Owners.ts"' : ""}`
  )
  const index = await api.openPackageIndex({ workspace: root })
  if (realpathSync(index.root) !== root) throw Error("Run at the declared workspace root")
  const resolution = api.resolver(index, process.env)
  return snapshot(index, api.metadata, target => api.effectiveKinds(resolution, target), api.owners)
}

async function main(args) {
  if (args.length === 1 && args[0] === "--help") return console.log(usage)
  const includeOwners = args[0] === "--include-owners"
  if (includeOwners) args = args.slice(1)
  if (args.length !== 1 || !args[0] || args[0].startsWith("-")) throw Error(usage)
  const [output] = args
  if (lstatSync(output, { throwIfNoEntry: false })) throw Error(`Output already exists: ${output}`)
  const manifest = await load(realpathSync("."), includeOwners)
  writeManifest(output, manifest)
}

// Count tokens as Zig 0.17.1's JSON scanner sees them in a complete
// JSON.stringify output. A literal quote or backslash starts a new text
// fragment. Control escapes have a token of their own. Even an empty
// final string fragment has a closing token.
function stringTokens(text) {
  let count = 1
  let fragment = false
  for (const char of text) {
    const control = char.charCodeAt(0) < 32
    if (fragment && (control || char === '"' || char === "\\")) count++
    if (control) count++
    fragment = !control
  }
  return count
}

function tokens(value) {
  if (typeof value === "string") return stringTokens(value)
  if (value === null || typeof value !== "object") return 1
  let count = 2 // opening and closing delimiters
  if (Array.isArray(value)) {
    for (const item of value) count += tokens(item)
  } else {
    for (const [key, item] of Object.entries(value)) {
      if (item !== undefined) count += stringTokens(key) + tokens(item)
    }
  }
  return count
}

export function writeManifest(output, manifest) {
  const json = JSON.stringify(manifest) + "\n"
  if (Buffer.byteLength(json) > 4 * 1024 * 1024) throw Error("Manifest exceeds the native 4 MiB limit")
  if (tokens(manifest) > 200_000) throw Error("Manifest exceeds the native 200,000-token limit")
  writeFileSync(output, json, { flag: "wx", mode: 0o600 })
}

if (import.meta.main) {
  await main(process.argv.slice(2)).catch(error => {
    console.error(error.message)
    process.exitCode = 1
  })
}
