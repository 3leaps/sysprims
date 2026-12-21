import fs from "node:fs";
import path from "node:path";

import { SysprimsError, SysprimsErrorCode } from "./errors";
import type { SysprimsLib } from "./ffi";

export type SupportedBindingId =
	| "darwin-arm64"
	| "linux-x64-gnu"
	| "linux-x64-musl"
	| "linux-arm64-gnu"
	| "linux-arm64-musl"
	| "win32-x64-msvc"
	| "win32-arm64-msvc";

export interface RuntimeTarget {
	platform: string;
	arch: string;
	isMusl?: () => boolean;
}

const SUPPORTED_PLATFORMS_SUMMARY =
	"Supported platforms: linux/x64 (glibc, musl), linux/arm64 (glibc, musl), " +
	"darwin/arm64, win32/x64, win32/arm64.";

function isFileMusl(entry: string): boolean {
	return entry.includes("libc.musl-") || entry.includes("ld-musl-");
}

function isMuslFromReport(): boolean | null {
	const report = (
		process as unknown as { report?: { getReport?: () => unknown } }
	).report;
	if (!report || typeof report.getReport !== "function") return null;

	try {
		const r = report.getReport() as {
			header?: { glibcVersionRuntime?: string };
			sharedObjects?: unknown;
		};
		if (r?.header?.glibcVersionRuntime) return false;
		if (Array.isArray(r?.sharedObjects)) {
			if (
				r.sharedObjects.some(
					(entry) => typeof entry === "string" && isFileMusl(entry),
				)
			) {
				return true;
			}
			if (
				r.sharedObjects.some(
					(entry) =>
						typeof entry === "string" &&
						(entry.includes("libc.so") || entry.includes("ld-linux")),
				)
			) {
				return false;
			}
		}
		return null;
	} catch {
		return null;
	}
}

function isMuslFromFilesystem(): boolean | null {
	try {
		return fs.readFileSync("/usr/bin/ldd", "utf8").includes("musl");
	} catch {
		return null;
	}
}

function isMusl(): boolean {
	const fromReport = isMuslFromReport();
	if (fromReport !== null) return fromReport;
	const fromFs = isMuslFromFilesystem();
	if (fromFs !== null) return fromFs;
	// Safe fallback for minimal musl containers without process.report or /usr/bin/ldd.
	return true;
}

export function bindingIdForRuntime(
	runtime: RuntimeTarget = {
		platform: process.platform,
		arch: process.arch,
	},
): SupportedBindingId {
	const { platform, arch } = runtime;

	if (platform === "darwin") {
		if (arch !== "arm64") {
			throw new SysprimsError(
				SysprimsErrorCode.NotSupported,
				`Unsupported platform for @3leaps/sysprims: ${platform}/${arch}. ` +
					`macOS x64 is not supported by sysprims. ${SUPPORTED_PLATFORMS_SUMMARY}`,
			);
		}
		return "darwin-arm64";
	}

	if (platform === "win32") {
		if (arch === "x64") return "win32-x64-msvc";
		if (arch === "arm64") return "win32-arm64-msvc";
		throw new SysprimsError(
			SysprimsErrorCode.NotSupported,
			`Unsupported platform for @3leaps/sysprims: ${platform}/${arch}. ${SUPPORTED_PLATFORMS_SUMMARY}`,
		);
	}

	if (platform === "linux") {
		const abi = (runtime.isMusl ?? isMusl)() ? "musl" : "gnu";
		if (arch === "x64") return `linux-x64-${abi}`;
		if (arch === "arm64") return `linux-arm64-${abi}`;
		throw new SysprimsError(
			SysprimsErrorCode.NotSupported,
			`Unsupported platform for @3leaps/sysprims: ${platform}/${arch}. ${SUPPORTED_PLATFORMS_SUMMARY}`,
		);
	}

	throw new SysprimsError(
		SysprimsErrorCode.NotSupported,
		`Unsupported platform for @3leaps/sysprims: ${platform}/${arch}. ${SUPPORTED_PLATFORMS_SUMMARY}`,
	);
}

function packageNameForBindingId(bindingId: SupportedBindingId): string {
	return `@3leaps/sysprims-${bindingId}`;
}

function localNodeFilename(bindingId: SupportedBindingId): string {
	return `sysprims.${bindingId}.node`;
}

/**
 * Load the optional platform package using static string-literal `require(...)`
 * calls wrapped in `try/catch` so bundlers such as `bun build --compile` can
 * statically analyze and embed whichever platform package is installed while
 * leaving uninstalled optional platform packages as runtime fallbacks.
 */
function requirePlatformPackage(bindingId: SupportedBindingId): SysprimsLib {
	let loadError: unknown = null;
	switch (bindingId) {
		case "darwin-arm64":
			try {
				// biome-ignore lint/suspicious/noExplicitAny: napi binding is runtime-loaded
				return require("@3leaps/sysprims-darwin-arm64") as any;
			} catch (e) {
				loadError = e;
			}
			break;
		case "linux-x64-gnu":
			try {
				// biome-ignore lint/suspicious/noExplicitAny: napi binding is runtime-loaded
				return require("@3leaps/sysprims-linux-x64-gnu") as any;
			} catch (e) {
				loadError = e;
			}
			break;
		case "linux-x64-musl":
			try {
				// biome-ignore lint/suspicious/noExplicitAny: napi binding is runtime-loaded
				return require("@3leaps/sysprims-linux-x64-musl") as any;
			} catch (e) {
				loadError = e;
			}
			break;
		case "linux-arm64-gnu":
			try {
				// biome-ignore lint/suspicious/noExplicitAny: napi binding is runtime-loaded
				return require("@3leaps/sysprims-linux-arm64-gnu") as any;
			} catch (e) {
				loadError = e;
			}
			break;
		case "linux-arm64-musl":
			try {
				// biome-ignore lint/suspicious/noExplicitAny: napi binding is runtime-loaded
				return require("@3leaps/sysprims-linux-arm64-musl") as any;
			} catch (e) {
				loadError = e;
			}
			break;
		case "win32-x64-msvc":
			try {
				// biome-ignore lint/suspicious/noExplicitAny: napi binding is runtime-loaded
				return require("@3leaps/sysprims-win32-x64-msvc") as any;
			} catch (e) {
				loadError = e;
			}
			break;
		case "win32-arm64-msvc":
			try {
				// biome-ignore lint/suspicious/noExplicitAny: napi binding is runtime-loaded
				return require("@3leaps/sysprims-win32-arm64-msvc") as any;
			} catch (e) {
				loadError = e;
			}
			break;
	}
	throw (
		loadError ??
		new Error(`missing platform package ${packageNameForBindingId(bindingId)}`)
	);
}

export interface LoadNativeBindingOptions {
	runtime?: RuntimeTarget;
	requirePackage?: (bindingId: SupportedBindingId) => SysprimsLib;
}

export function loadNativeBinding(
	packageRoot: string | null,
	options: LoadNativeBindingOptions = {},
): SysprimsLib {
	const runtime = options.runtime ?? {
		platform: process.platform,
		arch: process.arch,
	};
	const bindingId = bindingIdForRuntime(runtime);
	const pkg = packageNameForBindingId(bindingId);

	// Prefer local build (git checkout / local path installs) when a real
	// package directory is present on disk. Inside standalone compiled binaries
	// (for example `bun build --compile`), `packageRoot` may be null.
	if (packageRoot !== null) {
		const localNode = path.join(
			packageRoot,
			"dist",
			"native",
			localNodeFilename(bindingId),
		);
		if (fs.existsSync(localNode)) {
			// biome-ignore lint/suspicious/noExplicitAny: napi binding is runtime-loaded
			return require(localNode) as any;
		}
	}

	// Otherwise require the platform package (npm optional dependency).
	const loadPkg = options.requirePackage ?? requirePlatformPackage;
	try {
		return loadPkg(bindingId);
	} catch (e) {
		const msg = e instanceof Error ? e.message : String(e);
		throw new SysprimsError(
			SysprimsErrorCode.ResourceUnavailable,
			`Failed to load @3leaps/sysprims native addon for platform ${runtime.platform}/${runtime.arch} (${bindingId}).\n` +
				`Expected package: ${pkg}\n` +
				"\n" +
				"If you are installing from a git checkout or local path, build the native addon first:\n" +
				"  npm run build:native\n" +
				"\n" +
				"If you are installing from npm, ensure optional dependencies are enabled and the platform prebuild package installed.\n" +
				`Original error: ${msg}`,
		);
	}
}
