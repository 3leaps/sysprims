#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join, posix, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const defaultRoot = resolve(scriptDir, "..");
const platformNames = [
  "@3leaps/sysprims-darwin-arm64",
  "@3leaps/sysprims-linux-arm64-gnu",
  "@3leaps/sysprims-linux-arm64-musl",
  "@3leaps/sysprims-linux-x64-gnu",
  "@3leaps/sysprims-linux-x64-musl",
  "@3leaps/sysprims-win32-arm64-msvc",
  "@3leaps/sysprims-win32-x64-msvc",
];
const nativeDirectories = [
  "darwin-arm64",
  "linux-arm64-gnu",
  "linux-arm64-musl",
  "linux-x64-gnu",
  "linux-x64-musl",
  "win32-arm64-msvc",
  "win32-x64-msvc",
];
const baseOwnedPaths = [
  "VERSION",
  "Cargo.toml",
  "Cargo.lock",
  "bindings/python/pyproject.toml",
  "bindings/python/Cargo.toml",
  "bindings/python/Cargo.lock",
  "bindings/typescript/sysprims/package.json",
  "bindings/typescript/sysprims/package-lock.json",
  ...nativeDirectories.map(
    (directory) =>
      `bindings/typescript/sysprims/npm/${directory}/package.json`,
  ),
];
const legacyGoOwnedPaths = [
  "bindings/go/sysprims/README.md",
  "bindings/go/sysprims/go.mod",
  "bindings/go/sysprims/prebuilt-manifest.json",
];
const rootGoModulePath = "github.com/3leaps/sysprims";
const goModulePath = "github.com/3leaps/sysprims/bindings/go/sysprims";
const goPlatforms = [
  "darwin-amd64",
  "darwin-arm64",
  "linux-amd64",
  "linux-amd64-musl",
  "linux-arm64",
  "linux-arm64-musl",
  "windows-amd64",
  "windows-arm64",
];
const semverSource =
  "(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)\\.(?:0|[1-9]\\d*)(?:-(?:(?:0|[1-9]\\d*|\\d*[A-Za-z-][0-9A-Za-z-]*)(?:\\.(?:0|[1-9]\\d*|\\d*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\\+(?:[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*))?";
const semverPattern = new RegExp(`^${semverSource}$`);

function fail(message) {
  throw new Error(message);
}

function parseArguments(argv) {
  const values = [...argv];
  const command = values.shift();
  let root = defaultRoot;

  for (let index = 0; index < values.length; index += 1) {
    if (values[index] === "--root") {
      if (!values[index + 1]) {
        fail("--root requires a path");
      }
      root = resolve(values[index + 1]);
      values.splice(index, 2);
      index -= 1;
    }
  }

  return { command, root, values };
}

function readJson(path) {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch (error) {
    fail(`cannot parse JSON ${path}: ${error.message}`);
  }
}

function sha256(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

export function readReleasePlan(root, version = readCanonicalVersion(root)) {
  const relativePath = `docs/releases/v${version}.json`;
  const path = join(root, relativePath);
  if (!existsSync(path)) fail(`release plan is missing: ${relativePath}`);
  return { plan: validateReleasePlan(readJson(path), version), path, relativePath };
}

// The plan as committed at `commit`, read from its blob; the working tree and
// index are never consulted.
export function readReleasePlanAt(root, commit, version) {
  const relativePath = `docs/releases/v${version}.json`;
  const result = spawnSync("git", ["cat-file", "blob", `${commit}:${relativePath}`], { cwd: root, encoding: "utf8" });
  if (result.status !== 0) fail(`release plan is missing at ${commit}: ${relativePath}`);
  let plan;
  try {
    plan = JSON.parse(result.stdout);
  } catch (error) {
    fail(`cannot parse JSON ${relativePath} at ${commit}: ${error.message}`);
  }
  return { plan: validateReleasePlan(plan, version), relativePath };
}

function requiresPythonSurface(version) {
  const core = String(version).split(/[+-]/)[0] ?? "";
  const parts = core.split(".").map(Number);
  if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n))) return true;
  const [major, minor, patch] = parts;
  if (major > 0 || minor > 3) return true;
  return minor === 3 && patch >= 1;
}

// The C-ABI FFI surface (ffi/sysprims-ffi) was retired in 0.5.0 together
// with the cgo Go bindings. Plans before 0.5.0 must declare it as publish;
// plans from 0.5.0 onward must not declare it.
function requiresFfiSurface(version) {
  const core = String(version).split(/[+-]/)[0] ?? "";
  const parts = core.split(".").map(Number);
  if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n))) return true;
  const [major, minor] = parts;
  return major === 0 && minor < 5;
}

function validateReleasePlan(plan, version) {
  const errors = [];
  if (plan.schema !== "sysprims-release-plan/v1") errors.push("unknown release plan schema");
  if (plan.version !== version) errors.push(`release plan version is ${JSON.stringify(plan.version)}, expected ${version}`);
  if (plan.provenance_policy !== "commit_footer") errors.push("release plan provenance_policy must be commit_footer");
  const surfaces = plan.surfaces;
  if (!surfaces || typeof surfaces !== "object" || Array.isArray(surfaces)) {
    errors.push("release plan surfaces object is missing");
  } else {
    const hasPython = Object.hasOwn(surfaces, "python") || requiresPythonSurface(version);
    const hasFfi = requiresFfiSurface(version);
    const expectedSurfaceNames = ["cli", ...(hasFfi ? ["ffi"] : []), "go", ...(hasPython ? ["python"] : []), "rust", "typescript"];
    const actualSurfaceNames = Object.keys(surfaces).sort();
    if (JSON.stringify(actualSurfaceNames) !== JSON.stringify(expectedSurfaceNames)) {
      errors.push(`release plan surface set must be exactly ${expectedSurfaceNames.join(", ")}`);
    }
    for (const name of hasFfi ? ["rust", "cli", "ffi"] : ["rust", "cli"]) {
      if (surfaces[name]?.disposition !== "publish") errors.push(`${name} disposition must be publish`);
    }
    const optionalSkipSurfaces = hasPython ? ["go", "python", "typescript"] : ["go", "typescript"];
    for (const name of optionalSkipSurfaces) {
      const surface = surfaces[name];
      if (!surface || !["publish", "skip"].includes(surface.disposition)) {
        errors.push(`${name} disposition must be publish or skip`);
        continue;
      }
      if (surface.disposition === "skip") {
        try { validateSemver(surface.retained_version, `${name} retained_version`); }
        catch (error) { errors.push(error.message); }
        if (surface.retained_version === version) errors.push(`${name} skip retained_version must differ from the release version`);
      } else if ("retained_version" in surface) {
        errors.push(`${name} retained_version is only valid for skip`);
      }
    }
    if (surfaces.python?.lock_phase !== undefined) {
      errors.push("python lock_phase is not supported; omit it");
    }
    if (surfaces.go && !["pre_build", "resolved"].includes(surfaces.go.lock_phase)) {
      errors.push("go lock_phase must be pre_build or resolved");
    }
    if (surfaces.go?.disposition === "skip" && surfaces.go.lock_phase !== "resolved") {
      errors.push("skipped go surface must use resolved lock_phase");
    }
    // TypeScript platform pins are injected at publish time, so the lock never
    // carries registry evidence and no TypeScript lock phase applies. Plans
    // from v0.2.x carry the retired field; it is accepted only with its old
    // values and otherwise ignored.
    if (
      surfaces.typescript?.lock_phase !== undefined &&
      !["resolved", "pre_registry"].includes(surfaces.typescript.lock_phase)
    ) {
      errors.push("typescript lock_phase is retired; omit it");
    }
  }
  if (errors.length) fail(errors.join("; "));
  return plan;
}

function plannedVersion(surface, releaseVersion) {
  return surface.disposition === "publish" ? releaseVersion : surface.retained_version;
}

function writeJsonAtomic(path, value) {
  writeTextAtomic(path, `${JSON.stringify(value, null, 2)}\n`);
}

function writeTextAtomic(path, value) {
  const temporary = `${path}.version-pack-${process.pid}`;
  writeFileSync(temporary, value);
  renameSync(temporary, path);
}

function validateSemver(value, label = "version") {
  if (!semverPattern.test(value)) {
    fail(`${label} is not canonical SemVer: ${JSON.stringify(value)}`);
  }
  return value;
}

function readCanonicalVersion(root) {
  const contents = readFileSync(join(root, "VERSION"), "utf8");
  const match = contents.match(/^([^\r\n]+)\n$/);
  if (!match) {
    fail("VERSION must contain one canonical SemVer followed by LF");
  }
  return validateSemver(match[1], "VERSION");
}

function run(root, command, args, options = {}) {
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: "utf8",
    ...options,
  });
  if (result.error) {
    fail(`cannot run ${command}: ${result.error.message}`);
  }
  if (result.status !== 0) {
    const detail = `${result.stderr || ""}${result.stdout || ""}`.trim();
    fail(
      `${command} ${args.join(" ")} failed${detail ? `:\n${detail}` : ""}`,
    );
  }
  return result.stdout;
}

function ownedPathsForRoot(root) {
  const hasLegacyGo = existsSync(join(root, "bindings/go/sysprims"));
  if (hasLegacyGo) {
    return [...baseOwnedPaths, ...legacyGoOwnedPaths];
  }
  const paths = [...baseOwnedPaths, "go.mod"];
  if (existsSync(join(root, "procobserve"))) {
    paths.push("procobserve/host.go");
  }
  return paths;
}

function preflight(root) {
  const owned = ownedPathsForRoot(root);
  for (const relativePath of owned) {
    const path = join(root, relativePath);
    if (!existsSync(path)) {
      fail(`required version-pack path is missing: ${relativePath}`);
    }
  }

  for (const relativePath of owned.filter((path) =>
    path.endsWith(".json"),
  )) {
    readJson(join(root, relativePath));
  }

  run(root, "cargo", ["set-version", "-V"]);
  const metadata = JSON.parse(
    run(root, "cargo", ["metadata", "--no-deps", "--format-version", "1"]),
  );
  const paths = new Set(owned);
  const canonicalRoot = realpathSync(root);
  for (const pkg of metadata.packages) {
    const manifestPath = relative(
      canonicalRoot,
      realpathSync(pkg.manifest_path),
    );
    if (manifestPath.startsWith("..")) {
      fail(`workspace manifest escapes repository root: ${pkg.manifest_path}`);
    }
    paths.add(manifestPath);
  }
  return [...paths];
}

function cargoMetadata(root, locked = true) {
  const args = ["metadata", "--no-deps", "--format-version", "1"];
  if (locked) {
    args.push("--locked");
  }
  return JSON.parse(run(root, "cargo", args));
}

function checkCargo(root, expected, errors) {
  let metadata;
  try {
    metadata = cargoMetadata(root);
  } catch (error) {
    errors.push(`Cargo workspace/lock metadata is stale: ${error.message}`);
    return;
  }

  const workspaceMembers = new Set(metadata.workspace_members);
  const workspacePackages = metadata.packages.filter((pkg) =>
    workspaceMembers.has(pkg.id),
  );
  if (workspacePackages.length === 0) {
    errors.push("Cargo metadata returned no workspace packages");
    return;
  }

  for (const pkg of workspacePackages) {
    if (pkg.version !== expected) {
      errors.push(
        `Cargo workspace package ${pkg.name} is ${pkg.version}, expected ${expected}`,
      );
    }
    for (const dependency of pkg.dependencies) {
      if (
        dependency.name.startsWith("sysprims-") &&
        dependency.source === null &&
        dependency.req !== "*" &&
        dependency.req !== expected &&
        dependency.req !== `=${expected}` &&
        dependency.req !== `^${expected}`
      ) {
        errors.push(
          `Cargo internal dependency ${pkg.name} -> ${dependency.name} pins ${dependency.req}, expected ${expected}`,
        );
      }
    }
  }
}

// Platform optionalDependencies are injected at publish time
// (bindings/typescript/sysprims/scripts/set-platform-packages.js) so `npm ci`
// works before same-version platform packages exist in the registry. The
// committed manifests must not carry them.
function checkNoOptionalPins(value, label, errors) {
  if (value !== undefined) {
    errors.push(`${label} must be absent; platform pins are injected at publish time`);
  }
}

// The committed TypeScript lock must stay in the exact shape npm writes for a
// registry-only tree, and every entry is bound to what npm will download:
//   - keys follow the install-path grammar node_modules/<name>(/node_modules/<name>)*
//   - <name> is a lowercase npm package name (whole scope, no trailing dot)
//   - resolved is exactly the registry tarball URL for the entry's real name
//     (entry.name for an alias, else the folder) and version
//   - integrity is a single full SHA-512 digest; links are not allowed
// Platform packages are then refused by the name npm actually fetches, so
// no alternative spelling, alias or tarball URL can bring one in. Root
// dependency specs are limited to semver ranges and npm: aliases of
// well-formed names.
const registryTarballPrefix = "https://registry.npmjs.org/";
// Legacy mixed-case registry names (JSONStream, Base64) and inBundle entries
// without a resolved tarball are refused by design; none is in this tree.

// npm names: lowercase; an unscoped name may not start with "." or "_";
// scope and scoped package parts may start with "_". No part ends with a dot.
const unscopedSegment = "[a-z0-9~-](?:[a-z0-9._~-]*[a-z0-9_~-])?";
const scopedSegment = "[a-z0-9_~-](?:[a-z0-9._~-]*[a-z0-9_~-])?";
const packageNamePattern = `(?:@${scopedSegment}/${scopedSegment}|${unscopedSegment})`;
const packageNameRe = new RegExp(`^${packageNamePattern}$`);
const installPathRe = new RegExp(
  `^node_modules/${packageNamePattern}(?:/node_modules/${packageNamePattern})*$`,
);
const sha512Re = /^sha512-[A-Za-z0-9+/]{86}==$/;
// Strict SemVer 2.0 (semver.org). It cannot contain "/", so a version can
// never alter the path of the tarball URL built from it.
const semverRe = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;
// Root dependency specs must be a registry range or a dist-tag. A range is
// "||"-separated sets of space-separated comparators or hyphen ranges over
// partial versions (x, X and * wildcards, optional leading v). A tag is an
// identifier with no dot. npm reads a spec ending in .tgz, .tar.gz or .tar
// as a local tarball even when it looks like a version (1.2.3-beta.1.tgz),
// so those are refused separately. The lock binding is the primary control;
// this keeps the manifest from naming a non-registry source at all.
const dotIdentifiers = "[0-9A-Za-z-]+(?:\\.[0-9A-Za-z-]+)*";
const partialVersion = `v?(?:[0-9]+|[xX*])(?:\\.(?:[0-9]+|[xX*])){0,2}(?:-${dotIdentifiers})?(?:\\+${dotIdentifiers})?`;
const comparator = `(?:[<>]=?|=|\\^|~)?\\s*${partialVersion}`;
const rangeSet = `(?:${partialVersion}\\s+-\\s+${partialVersion}|${comparator}(?:\\s+${comparator})*)`;
const registryRangeRe = new RegExp(`^\\s*${rangeSet}(?:\\s*\\|\\|\\s*${rangeSet})*\\s*$`);
const distTagRe = /^[A-Za-z][A-Za-z0-9_-]*$/;
const tarballSuffixRe = /\.(?:tgz|tar\.gz|tar)\s*$/i;
const isRegistrySpec = (spec) =>
  !tarballSuffixRe.test(spec) &&
  (spec === "" || registryRangeRe.test(spec) || distTagRe.test(spec));

// Keys are validated against installPathRe first, so components are
// separated by "/node_modules/" and the first one follows "node_modules/".
function lockFolderName(key) {
  const rest = key.startsWith("node_modules/") ? key.slice("node_modules/".length) : key;
  const separator = rest.lastIndexOf("/node_modules/");
  return separator < 0 ? rest : rest.slice(separator + "/node_modules/".length);
}

function registryTarballUrl(name, version) {
  return `${registryTarballPrefix}${name}/-/${name.split("/").at(-1)}-${version}.tgz`;
}

function lockShapeErrors(packages) {
  const errors = [];
  for (const [key, entry] of Object.entries(packages ?? {})) {
    if (key === "") continue;
    if (!installPathRe.test(key)) {
      errors.push(`package-lock key ${JSON.stringify(key)} is not a canonical registry install path`);
      continue;
    }
    if (entry === null || typeof entry !== "object" || Object.hasOwn(entry, "link")) {
      errors.push(`package-lock entry ${key} is a link or malformed; only registry packages are allowed`);
      continue;
    }
    const realName = entry.name ?? lockFolderName(key);
    if (typeof realName !== "string" || !packageNameRe.test(realName)) {
      errors.push(`package-lock entry ${key} has an invalid package name ${JSON.stringify(entry.name)}`);
      continue;
    }
    const expectedUrl = typeof entry.version === "string" && semverRe.test(entry.version)
      ? registryTarballUrl(realName, entry.version)
      : null;
    if (
      expectedUrl === null ||
      entry.resolved !== expectedUrl ||
      typeof entry.integrity !== "string" ||
      !sha512Re.test(entry.integrity)
    ) {
      errors.push(`package-lock entry ${key} lacks a registry tarball and sha512 integrity matching ${realName}`);
      continue;
    }
  }
  return errors;
}

export function platformLockEntries(packages) {
  const platformSet = new Set(platformNames);
  const hits = [];
  for (const [key, entry] of Object.entries(packages ?? {})) {
    if (key === "") continue;
    const candidates = [lockFolderName(key)];
    if (typeof entry?.name === "string") candidates.push(entry.name);
    if (typeof entry?.resolved === "string" && entry.resolved.startsWith(registryTarballPrefix)) {
      const path = entry.resolved.slice(registryTarballPrefix.length).split("/-/")[0];
      try { candidates.push(decodeURIComponent(path)); } catch { candidates.push(path); }
    }
    for (const candidate of candidates) {
      const normalized = candidate.toLowerCase().replace(/\.+$/, "");
      if (platformSet.has(normalized)) hits.push([key, candidate]);
    }
  }
  return hits;
}

// Root manifest dependency specs must stay on the registry: a range or tag
// for the named package, or npm:<name>@<range> for an alias. Bundle fields
// may be a boolean or a list of names. overrides is not allowed.
const dependencyMapFields = [
  "dependencies",
  "devDependencies",
  "peerDependencies",
  "optionalDependencies",
];
const bundleFields = ["bundleDependencies", "bundledDependencies"];

export function checkManifestPlatformDeps(manifest, label, errors) {
  const platformSet = new Set(platformNames);
  const isPlatform = (name) => platformSet.has(name.toLowerCase().replace(/\.+$/, ""));
  if (manifest && Object.hasOwn(manifest, "overrides")) {
    errors.push(`${label}.overrides is not allowed`);
  }
  for (const field of bundleFields) {
    const value = manifest?.[field];
    if (value === undefined || typeof value === "boolean") continue;
    if (!Array.isArray(value)) {
      errors.push(`${label}.${field} must be a boolean or a list of names`);
      continue;
    }
    for (const name of value) {
      if (typeof name !== "string" || !packageNameRe.test(name) || isPlatform(name)) {
        errors.push(`${label}.${field} must not name platform package ${name}`);
      }
    }
  }
  for (const field of dependencyMapFields) {
    const deps = manifest?.[field];
    if (deps === undefined) continue;
    if (deps === null || typeof deps !== "object" || Array.isArray(deps)) {
      errors.push(`${label}.${field} is malformed; expected a name-to-spec map`);
      continue;
    }
    for (const [name, spec] of Object.entries(deps)) {
      if (isPlatform(name)) {
        errors.push(`${label}.${field} must not name platform package ${name}`);
        continue;
      }
      if (typeof spec !== "string") {
        errors.push(`${label}.${field}.${name} has a non-string spec`);
        continue;
      }
      const alias = spec.match(/^npm:(.+)@([^@]+)$/i);
      if (alias) {
        if (isPlatform(alias[1])) {
          errors.push(`${label}.${field} must not name platform package ${alias[1]}`);
        } else if (!packageNameRe.test(alias[1]) || !isRegistrySpec(alias[2])) {
          errors.push(`${label}.${field}.${name} has an unsupported alias spec ${JSON.stringify(spec)}`);
        }
      } else if (!isRegistrySpec(spec)) {
        errors.push(`${label}.${field}.${name} has an unsupported spec ${JSON.stringify(spec)}; use a registry range`);
      }
    }
  }
}

// Files and scripts that change what `npm ci` installs or runs without
// touching package-lock.json: a shrinkwrap (npm prefers it), a package-level
// .npmrc (it can point the registry elsewhere), a binding.gyp (npm runs an
// implicit node-gyp rebuild), and install or publish lifecycle scripts. CI
// also passes --ignore-scripts to every npm ci.
const npmInstallOverrideFiles = ["npm-shrinkwrap.json", ".npmrc", "binding.gyp"];
const npmInstallLifecycleScripts = [
  "preinstall",
  "install",
  "postinstall",
  "dependencies",
  "preprepare",
  "prepare",
  "postprepare",
  "prepublish",
  // Publish-time hooks run inside the trusted-publish job.
  "prepublishOnly",
  "publish",
  "postpublish",
  "prepack",
  "postpack",
];

export function checkNpmInstallSurface(packageDir, manifest, errors) {
  for (const file of npmInstallOverrideFiles) {
    if (existsSync(join(packageDir, file))) {
      errors.push(`TypeScript package must not contain ${file}`);
    }
  }
  const scripts = manifest?.scripts;
  if (scripts !== undefined && (scripts === null || typeof scripts !== "object" || Array.isArray(scripts))) {
    errors.push("TypeScript root package scripts is malformed");
    return;
  }
  for (const name of npmInstallLifecycleScripts) {
    if (scripts && Object.hasOwn(scripts, name)) {
      errors.push(`TypeScript root package must not define the ${name} install lifecycle script`);
    }
  }
}

function checkJson(root, expected, plan, errors) {
  const typescriptVersion = plannedVersion(plan.surfaces.typescript, expected);
  const rootPackage = readJson(
    join(root, "bindings/typescript/sysprims/package.json"),
  );
  if (rootPackage.name !== "@3leaps/sysprims") {
    errors.push("TypeScript root package name is not @3leaps/sysprims");
  }
  if (rootPackage.version !== typescriptVersion) {
    errors.push(
      `TypeScript root package is ${rootPackage.version}, expected ${typescriptVersion}`,
    );
  }
  checkNoOptionalPins(
    rootPackage.optionalDependencies,
    "TypeScript root optionalDependencies",
    errors,
  );
  checkManifestPlatformDeps(rootPackage, "TypeScript root package", errors);
  checkNpmInstallSurface(
    join(root, "bindings/typescript/sysprims"),
    rootPackage,
    errors,
  );

  for (let index = 0; index < nativeDirectories.length; index += 1) {
    const directory = nativeDirectories[index];
    const expectedName = platformNames[index];
    const nativePackage = readJson(
      join(
        root,
        "bindings/typescript/sysprims/npm",
        directory,
        "package.json",
      ),
    );
    if (nativePackage.name !== expectedName) {
      errors.push(
        `TypeScript native package ${directory} is named ${JSON.stringify(nativePackage.name)}, expected ${expectedName}`,
      );
    }
    if (nativePackage.version !== typescriptVersion) {
      errors.push(
        `TypeScript native package ${expectedName} is ${nativePackage.version}, expected ${typescriptVersion}`,
      );
    }
  }

  const lock = readJson(
    join(root, "bindings/typescript/sysprims/package-lock.json"),
  );
  if (lock.name !== "@3leaps/sysprims") {
    errors.push("package-lock root name is not @3leaps/sysprims");
  }
  if (lock.version !== typescriptVersion) {
    errors.push(
      `package-lock authored root version is ${lock.version}, expected ${typescriptVersion}`,
    );
  }
  const lockRoot = lock.packages?.[""];
  if (!lockRoot) {
    errors.push('package-lock authored packages[""] entry is missing');
  } else {
    if (lockRoot.name !== "@3leaps/sysprims") {
      errors.push('package-lock packages[""] name is not @3leaps/sysprims');
    }
    if (lockRoot.version !== typescriptVersion) {
      errors.push(
        `package-lock packages[""] version is ${lockRoot.version}, expected ${typescriptVersion}`,
      );
    }
    checkNoOptionalPins(
      lockRoot.optionalDependencies,
      'package-lock packages[""].optionalDependencies',
      errors,
    );
  }

  checkManifestPlatformDeps(lockRoot, 'package-lock packages[""]', errors);
  errors.push(...lockShapeErrors(lock.packages));
  for (const [key, identity] of platformLockEntries(lock.packages)) {
    errors.push(
      `package-lock must not resolve platform package ${identity} (at ${key}); platform pins are injected at publish time`,
    );
  }
}

function checkGo(root, expected, plan, errors) {
  if (!existsSync(join(root, "bindings/go/sysprims"))) {
    const rootGoModPath = join(root, "go.mod");
    if (!existsSync(rootGoModPath)) {
      errors.push("root go.mod is missing");
      return;
    }
    const rootGoMod = readFileSync(rootGoModPath, "utf8");
    const rootModuleLines = rootGoMod.match(/^module\s+(.+)$/gm) ?? [];
    if (rootModuleLines.length !== 1 || rootModuleLines[0] !== `module ${rootGoModulePath}`) {
      errors.push(`Root Go module path must be exactly ${rootGoModulePath}`);
    }
    if (/^\s*replace\b/m.test(rootGoMod)) {
      errors.push("root go.mod must not contain replace directives");
    }
    if (existsSync(join(root, "procobserve"))) {
      const hostGoPath = join(root, "procobserve/host.go");
      if (!existsSync(hostGoPath)) {
        errors.push("procobserve/host.go is missing");
      } else {
        const hostGo = readFileSync(hostGoPath, "utf8");
        extractUniqueRequiredVersion(
          hostGo,
          new RegExp(`\\bHostCollectorVersion\\s*=\\s*"(${semverSource})"`, "g"),
          "Go procobserve HostCollectorVersion",
          expected,
          errors,
        );
      }
    }
    return;
  }
  const goVersion = plannedVersion(plan.surfaces.go, expected);
  const goMod = readFileSync(join(root, "bindings/go/sysprims/go.mod"), "utf8");
  const moduleLines = goMod.match(/^module\s+(.+)$/gm) ?? [];
  if (moduleLines.length !== 1 || moduleLines[0] !== `module ${goModulePath}`) {
    errors.push(`Go module path must be exactly ${goModulePath}`);
  }
  checkGoReadme(root, goVersion, errors);
  const path = join(root, "bindings/go/sysprims/prebuilt-manifest.json");
  const manifest = readJson(path);
  if (manifest.schema !== "sysprims-go-prebuilt-manifest/v1") errors.push("unknown Go prebuilt manifest schema");
  if (manifest.module !== goModulePath) errors.push("Go prebuilt manifest module path mismatch");
  const preBuild = plan.surfaces.go.disposition === "publish" && plan.surfaces.go.lock_phase === "pre_build";
  if (!preBuild && manifest.release_version !== goVersion) errors.push(`Go prebuilt manifest release_version is ${manifest.release_version}, expected ${goVersion}`);
  if (preBuild && manifest.release_version === expected) errors.push("Go pre_build manifest must describe the prior committed native version, not claim VERSION");
  try { validateSemver(manifest.release_version, "Go prebuilt manifest release_version"); }
  catch (error) { errors.push(error.message); }
  if (!Number.isInteger(manifest.ffi_abi_version) || manifest.ffi_abi_version < 1) errors.push("Go prebuilt manifest ffi_abi_version must be a positive integer");
  if (JSON.stringify(manifest.required_platforms) !== JSON.stringify(goPlatforms)) errors.push("Go prebuilt manifest required_platforms is incomplete or out of order");
  if (manifest.header?.path !== "include/sysprims.h") errors.push("Go prebuilt manifest header path mismatch");
  else if (manifest.header.sha256 !== sha256(join(root, "bindings/go/sysprims", manifest.header.path))) errors.push("Go prebuilt header hash mismatch");
  const builds = Array.isArray(manifest.platforms) ? manifest.platforms : [];
  if (builds.length !== goPlatforms.length || builds.some((entry) => !goPlatforms.includes(entry.platform))) {
    errors.push("Go prebuilt manifest platform entries must equal the exact required platform set");
  }
  for (const platform of goPlatforms) {
    const entries = builds.filter((entry) => entry.platform === platform);
    if (entries.length !== 1) { errors.push(`Go prebuilt manifest requires one ${platform} entry`); continue; }
    const entry = entries[0];
    const wantedPath = `lib/${platform}/libsysprims_ffi.a`;
    if (entry.path !== wantedPath) errors.push(`Go prebuilt ${platform} path is ${entry.path}, expected ${wantedPath}`);
    else if (entry.sha256 !== sha256(join(root, "bindings/go/sysprims", entry.path))) errors.push(`Go prebuilt ${platform} hash mismatch`);
    const nativeVersion = preBuild ? manifest.release_version : goVersion;
    if (entry.reported_version !== nativeVersion) errors.push(`Go prebuilt ${platform} reported_version is ${entry.reported_version}, expected ${nativeVersion}`);
  }
}

function extractUniqueRequiredVersion(text, pattern, label, expected, errors) {
  const matches = [...text.matchAll(pattern)];
  if (matches.length === 0) {
    errors.push(`${label} is missing`);
    return;
  }
  if (matches.length !== 1) {
    const versions = matches.map((match) => match[1]).join(", ");
    errors.push(`${label} appears ${matches.length} times: ${versions}`);
    return;
  }
  const match = matches[0];
  if (match[1] !== expected) {
    errors.push(`${label} is ${match[1]}, expected ${expected}`);
  }
}

function checkGoReadme(root, expected, errors) {
  const readme = readFileSync(
    join(root, "bindings/go/sysprims/README.md"),
    "utf8",
  );
  extractUniqueRequiredVersion(
    readme,
    new RegExp(
      `go get github\\.com\\/3leaps\\/sysprims\\/bindings\\/go\\/sysprims@v(${semverSource})`,
      "g",
    ),
    "Go README install version",
    expected,
    errors,
  );
  extractUniqueRequiredVersion(
    readme,
    new RegExp(`The Go module resolves \`v(${semverSource})\``, "g"),
    "Go README module version",
    expected,
    errors,
  );
  extractUniqueRequiredVersion(
    readme,
    new RegExp(
      `\`bindings\\/go\\/sysprims\\/v(${semverSource})\` tag`,
      "g",
    ),
    "Go README path-prefixed tag version",
    expected,
    errors,
  );
  extractUniqueRequiredVersion(
    readme,
    new RegExp(`canonical \`v(${semverSource})\` tag`, "g"),
    "Go README canonical tag version",
    expected,
    errors,
  );
}

function parsePyprojectMeta(text) {
  let section = "";
  const names = [];
  const versions = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const header = trimmed.match(/^\[([^\]]+)\]\s*(?:#.*)?$/);
    if (header) {
      section = header[1].trim();
      continue;
    }
    if (section !== "project") continue;
    const nameMatch = trimmed.match(/^name\s*=\s*"([^"]*)"\s*(?:#.*)?$/);
    if (nameMatch) names.push(nameMatch[1]);
    const versionMatch = trimmed.match(/^version\s*=\s*"([^"]*)"\s*(?:#.*)?$/);
    if (versionMatch) versions.push(versionMatch[1]);
  }
  return { names, versions };
}

function replacePyprojectVersion(text, version) {
  let section = "";
  let replaced = 0;
  const lines = text.split("\n").map((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) return line;
    const header = trimmed.match(/^\[([^\]]+)\]\s*(?:#.*)?$/);
    if (header) {
      section = header[1].trim();
      return line;
    }
    if (section === "project" && /^\s*version\s*=\s*"[^"]*"\s*(?:#.*)?$/.test(line)) {
      replaced += 1;
      return line.replace(/(version\s*=\s*)"[^"]*"/, `$1"${version}"`);
    }
    return line;
  });
  if (replaced !== 1) {
    fail(`expected exactly one [project].version in bindings/python/pyproject.toml, found ${replaced}`);
  }
  return lines.join("\n");
}

function parseCargoLockPathPackages(lockText) {
  const parts = lockText.split(/\n(?=\[\[package\]\]\n)/);
  const entries = [];
  for (const part of parts) {
    if (!part.startsWith("[[package]]\n")) continue;
    if (/^source\s*=/m.test(part)) continue;
    const nameMatch = part.match(/^name\s*=\s*"([^"]+)"$/m);
    const versionMatch = part.match(/^version\s*=\s*"([^"]+)"$/m);
    if (nameMatch && versionMatch) {
      entries.push({ name: nameMatch[1], version: versionMatch[1] });
    }
  }
  return entries;
}

function rewriteCargoLockPathVersions(lockText, workspaceVersion, pythonVersion) {
  const parts = lockText.split(/\n(?=\[\[package\]\]\n)/);
  let sawPy = false;
  let sawWorkspace = false;
  const updated = parts.map((part) => {
    if (!part.startsWith("[[package]]\n") || /^source\s*=/m.test(part)) {
      return part;
    }
    const nameMatch = part.match(/^name\s*=\s*"([^"]+)"$/m);
    if (!nameMatch) return part;
    const name = nameMatch[1];
    if (name === "sysprims-py") {
      sawPy = true;
      return part.replace(/^version\s*=\s*"[^"]+"$/m, `version = "${pythonVersion}"`);
    }
    if (name.startsWith("sysprims-")) {
      sawWorkspace = true;
      return part.replace(/^version\s*=\s*"[^"]+"$/m, `version = "${workspaceVersion}"`);
    }
    return part;
  });
  if (!sawPy || !sawWorkspace) {
    fail("bindings/python/Cargo.lock is missing sysprims-py or workspace sysprims-* path packages");
  }
  return updated.join("\n");
}

function checkPython(root, expected, plan, errors) {
  const pythonVersion = plan.surfaces.python
    ? plannedVersion(plan.surfaces.python, expected)
    : expected;
  const pyprojectText = readFileSync(
    join(root, "bindings/python/pyproject.toml"),
    "utf8",
  );
  const { names, versions } = parsePyprojectMeta(pyprojectText);
  if (names.length !== 1 || names[0] !== "sysprims") {
    errors.push(
      `Python pyproject [project].name must be exactly "sysprims" (found ${JSON.stringify(names)})`,
    );
  }
  if (versions.length !== 1) {
    errors.push(
      `Python pyproject [project].version must appear once (found ${versions.length})`,
    );
  } else if (versions[0] !== pythonVersion) {
    errors.push(
      `Python pyproject [project].version is ${versions[0]}, expected ${pythonVersion}`,
    );
  }

  let metadata;
  try {
    metadata = JSON.parse(
      run(root, "cargo", [
        "metadata",
        "--manifest-path",
        "bindings/python/Cargo.toml",
        "--no-deps",
        "--format-version",
        "1",
        "--locked",
      ]),
    );
  } catch (error) {
    errors.push(`Python Cargo metadata/lock is stale: ${error.message}`);
    return;
  }

  const pyPkg = metadata.packages.find((pkg) => pkg.name === "sysprims-py");
  if (!pyPkg) {
    errors.push("bindings/python/Cargo.toml did not declare package sysprims-py");
    return;
  }
  if (pyPkg.version !== pythonVersion) {
    errors.push(
      `Python Cargo package sysprims-py is ${pyPkg.version}, expected ${pythonVersion}`,
    );
  }
  for (const dependency of pyPkg.dependencies) {
    if (
      dependency.name.startsWith("sysprims-") &&
      dependency.source === null &&
      dependency.req !== "*" &&
      dependency.req !== expected &&
      dependency.req !== `=${expected}` &&
      dependency.req !== `^${expected}`
    ) {
      errors.push(
        `Python Cargo internal dependency sysprims-py -> ${dependency.name} pins ${dependency.req}, expected ${expected}`,
      );
    }
  }

  const lockText = readFileSync(
    join(root, "bindings/python/Cargo.lock"),
    "utf8",
  );
  const pathPackages = parseCargoLockPathPackages(lockText);
  const lockPy = pathPackages.filter((pkg) => pkg.name === "sysprims-py");
  if (lockPy.length !== 1) {
    errors.push("bindings/python/Cargo.lock must contain one path package sysprims-py");
  } else if (lockPy[0].version !== pythonVersion) {
    errors.push(
      `bindings/python/Cargo.lock sysprims-py is ${lockPy[0].version}, expected ${pythonVersion}`,
    );
  }
  const workspaceDeps = pathPackages.filter(
    (pkg) => pkg.name !== "sysprims-py" && pkg.name.startsWith("sysprims-"),
  );
  if (workspaceDeps.length === 0) {
    errors.push("bindings/python/Cargo.lock lists no workspace sysprims-* path packages");
  }
  for (const pkg of workspaceDeps) {
    if (pkg.version !== expected) {
      errors.push(
        `bindings/python/Cargo.lock path package ${pkg.name} is ${pkg.version}, expected ${expected}`,
      );
    }
  }
}

function collectErrors(root) {
  const errors = [];
  let expected;
  try {
    expected = readCanonicalVersion(root);
  } catch (error) {
    return [error.message];
  }

  try {
    const { plan } = readReleasePlan(root, expected);
    checkCargo(root, expected, errors);
    checkJson(root, expected, plan, errors);
    checkGo(root, expected, plan, errors);
    checkPython(root, expected, plan, errors);
  } catch (error) {
    errors.push(error.message);
  }
  return errors;
}

function check(root, quiet = false) {
  const errors = collectErrors(root);
  if (errors.length > 0) {
    for (const error of errors) {
      console.error(`[ERROR] ${error}`);
    }
    fail(`version pack has ${errors.length} error(s)`);
  }
  if (!quiet) {
    console.log(`[ok] Version pack is coherent at ${readCanonicalVersion(root)}`);
  }
}

function updateJsonSurfaces(root, version) {
  const { plan } = readReleasePlan(root, version);
  if (plan.surfaces.typescript.disposition === "skip") return;
  const rootPath = join(root, "bindings/typescript/sysprims/package.json");
  const rootPackage = readJson(rootPath);
  rootPackage.version = version;
  writeJsonAtomic(rootPath, rootPackage);

  for (let index = 0; index < nativeDirectories.length; index += 1) {
    const path = join(
      root,
      "bindings/typescript/sysprims/npm",
      nativeDirectories[index],
      "package.json",
    );
    const nativePackage = readJson(path);
    if (nativePackage.name !== platformNames[index]) {
      fail(
        `refusing to rewrite unexpected native package ${path}: ${JSON.stringify(nativePackage.name)}`,
      );
    }
    nativePackage.version = version;
    writeJsonAtomic(path, nativePackage);
  }

  const lockPath = join(
    root,
    "bindings/typescript/sysprims/package-lock.json",
  );
  const lock = readJson(lockPath);
  if (!lock.packages?.[""]) {
    fail('package-lock authored packages[""] entry is missing');
  }
  lock.version = version;
  lock.packages[""].version = version;
  for (const [key] of platformLockEntries(lock.packages)) {
    delete lock.packages[key];
  }
  writeJsonAtomic(lockPath, lock);
}

function updateCargoWorkspaceDependencyPins(root, version) {
  const cargoPath = join(root, "Cargo.toml");
  let cargoToml = readFileSync(cargoPath, "utf8");
  let replaced = 0;
  cargoToml = cargoToml.replace(
    /^(sysprims-[A-Za-z0-9_-]+\s*=\s*\{[^\n]*\})$/gm,
    (line) => {
      if (!/\bversion\s*=/.test(line)) {
        fail(`workspace dependency is missing version pin: ${line}`);
      }
      replaced += 1;
      return line.replace(/\bversion\s*=\s*"[^"]+"/, `version = "${version}"`);
    }
  );
  if (replaced === 0) {
    fail("cannot find versioned sysprims workspace dependency pins");
  }
  writeTextAtomic(cargoPath, cargoToml);
}

function replaceExactlyOnce(text, pattern, replacement, label) {
  const matches = [...text.matchAll(pattern)];
  if (matches.length !== 1) {
    fail(`expected exactly one ${label} replacement, found ${matches.length}`);
  }
  return text.replace(pattern, replacement);
}

function updateGoHostCollectorVersion(root, version) {
  if (existsSync(join(root, "bindings/go/sysprims"))) return;
  if (!existsSync(join(root, "procobserve"))) return;
  const hostGoPath = join(root, "procobserve/host.go");
  let hostGo = readFileSync(hostGoPath, "utf8");
  hostGo = replaceExactlyOnce(
    hostGo,
    new RegExp(`(\\bHostCollectorVersion\\s*=\\s*")${semverSource}(")`, "g"),
    (_match, prefix, suffix) => `${prefix}${version}${suffix}`,
    "Go procobserve HostCollectorVersion",
  );
  writeTextAtomic(hostGoPath, hostGo);
}

function updateGoReadme(root, version) {
  if (!existsSync(join(root, "bindings/go/sysprims/README.md"))) return;
  const { plan } = readReleasePlan(root, version);
  if (plan.surfaces.go.disposition === "skip") return;
  const readmePath = join(root, "bindings/go/sysprims/README.md");
  let readme = readFileSync(readmePath, "utf8");
  readme = replaceExactlyOnce(
    readme,
    new RegExp(
      `(go get github\\.com\\/3leaps\\/sysprims\\/bindings\\/go\\/sysprims@)v${semverSource}`,
      "g",
    ),
    (_match, prefix) => `${prefix}v${version}`,
    "Go README install version",
  );
  readme = replaceExactlyOnce(
    readme,
    new RegExp(`(The Go module resolves \`)v${semverSource}(\`)`, "g"),
    (_match, prefix, suffix) => `${prefix}v${version}${suffix}`,
    "Go README module version",
  );
  readme = replaceExactlyOnce(
    readme,
    new RegExp(`(\`bindings\\/go\\/sysprims\\/)v${semverSource}(\` tag)`, "g"),
    (_match, prefix, suffix) => `${prefix}v${version}${suffix}`,
    "Go README path-prefixed tag version",
  );
  readme = replaceExactlyOnce(
    readme,
    new RegExp(`(canonical \`)v${semverSource}(\` tag)`, "g"),
    (_match, prefix, suffix) => `${prefix}v${version}${suffix}`,
    "Go README canonical tag version",
  );
  writeTextAtomic(readmePath, readme);
}

function withRollback(root, paths, operation) {
  const backupRoot = mkdtempSync(join(tmpdir(), "sysprims-version-pack-"));
  try {
    for (const relativePath of paths) {
      const backupPath = join(backupRoot, relativePath);
      mkdirSync(dirname(backupPath), { recursive: true });
      copyFileSync(join(root, relativePath), backupPath);
    }
    try {
      operation();
    } catch (error) {
      for (const relativePath of paths) {
        copyFileSync(join(backupRoot, relativePath), join(root, relativePath));
      }
      throw new Error(`version-pack update rolled back: ${error.message}`);
    }
  } finally {
    rmSync(backupRoot, { recursive: true, force: true });
  }
}

function updatePythonSurfaces(root, version) {
  const { plan } = readReleasePlan(root, version);
  const pythonVersion = plan.surfaces.python
    ? plannedVersion(plan.surfaces.python, version)
    : version;
  if (plan.surfaces.python?.disposition !== "skip") {
    const pyprojectPath = join(root, "bindings/python/pyproject.toml");
    const pyprojectText = readFileSync(pyprojectPath, "utf8");
    writeTextAtomic(pyprojectPath, replacePyprojectVersion(pyprojectText, version));
    run(
      root,
      "cargo",
      ["set-version", "--manifest-path", "bindings/python/Cargo.toml", version],
      { stdio: "inherit" },
    );
  }
  const lockPath = join(root, "bindings/python/Cargo.lock");
  const lockText = readFileSync(lockPath, "utf8");
  writeTextAtomic(
    lockPath,
    rewriteCargoLockPathVersions(lockText, version, pythonVersion),
  );
}

export function synchronize(
  root,
  requestedVersion,
  { afterCargoSetVersion } = {},
) {
  const paths = preflight(root);
  const version = requestedVersion ?? readCanonicalVersion(root);
  validateSemver(version);

  withRollback(root, paths, () => {
    if (requestedVersion !== undefined) {
      writeTextAtomic(join(root, "VERSION"), `${version}\n`);
    }
    run(root, "cargo", ["set-version", "--workspace", version], {
      stdio: "inherit",
    });
    updateCargoWorkspaceDependencyPins(root, version);
    afterCargoSetVersion?.();
    updateJsonSurfaces(root, version);
    updateGoReadme(root, version);
    updateGoHostCollectorVersion(root, version);
    updatePythonSurfaces(root, version);
    check(root, true);
  });

  console.log(`[ok] Version pack synchronized at ${version}`);
}

function bump(root, component) {
  const current = readCanonicalVersion(root);
  const match = current.match(semverPattern);
  if (current.includes("-") || current.includes("+")) {
    fail(`cannot ${component}-bump prerelease/build version ${current}`);
  }
  let [major, minor, patch] = current.split(".").map(Number);
  if (component === "patch") {
    patch += 1;
  } else if (component === "minor") {
    minor += 1;
    patch = 0;
  } else if (component === "major") {
    major += 1;
    minor = 0;
    patch = 0;
  } else {
    fail(`unknown bump component: ${component}`);
  }
  synchronize(root, `${major}.${minor}.${patch}`);
}

function main() {
  const { command, root, values } = parseArguments(process.argv.slice(2));
  switch (command) {
    case "plan-check":
      if (values.length !== 0) fail("plan-check takes no positional arguments");
      readReleasePlan(root);
      console.log(`[ok] Release plan is valid at ${readCanonicalVersion(root)}`);
      break;
    case "check":
      if (values.length !== 0) fail("check takes no positional arguments");
      check(root);
      break;
    case "sync":
      if (values.length !== 0) fail("sync takes no positional arguments");
      synchronize(root);
      break;
    case "set":
      if (values.length !== 1) fail("set requires exactly one SemVer");
      synchronize(root, validateSemver(values[0]));
      break;
    case "bump":
      if (values.length !== 1) {
        fail("bump requires one of: patch, minor, major");
      }
      bump(root, values[0]);
      break;
    case "owned-paths":
      if (values.length !== 0) {
        fail("owned-paths takes no positional arguments");
      }
      console.log(preflight(root).join("\n"));
      break;
    default:
      fail(
        "usage: version-pack.mjs <plan-check|check|sync|set VERSION|bump patch|minor|major|owned-paths> [--root PATH]",
      );
  }
}

if (
  process.argv[1] &&
  existsSync(process.argv[1]) &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
) {
  try {
    main();
  } catch (error) {
    console.error(`[ERROR] ${error.message}`);
    process.exitCode = 1;
  }
}
