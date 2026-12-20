#!/usr/bin/env node
// Smoke test: validate `@3leaps/sysprims` inside a standalone `bun build --compile`
// binary executed from an isolated directory with no `node_modules` or `package.json`.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const pkgRoot = path.resolve(scriptDir, "..");
const distDir = path.join(pkgRoot, "dist");
const nativeDir = path.join(distDir, "native");

function findBuiltAddon() {
	if (!fs.existsSync(nativeDir)) {
		throw new Error(
			`missing ${nativeDir}; run 'npm run build && npm run build:native' first`,
		);
	}
	const files = fs
		.readdirSync(nativeDir)
		.filter((name) => /^sysprims\..+\.node$/.test(name));
	if (files.length !== 1) {
		throw new Error(
			`expected exactly 1 built .node addon in ${nativeDir}, found ${files.length}: ${files.join(", ")}`,
		);
	}
	const addonFile = files[0];
	const bindingId = addonFile.replace(/^sysprims\./, "").replace(/\.node$/, "");
	return { addonFile, addonPath: path.join(nativeDir, addonFile), bindingId };
}

function mustRun(cmd, args, options = {}) {
	const result = spawnSync(cmd, args, { encoding: "utf8", ...options });
	if (result.error) {
		throw new Error(`failed to spawn ${cmd}: ${result.error.message}`);
	}
	if (result.status !== 0 || result.signal !== null) {
		throw new Error(
			`${cmd} ${args.join(" ")} failed (exit ${result.status}, signal ${result.signal ?? "none"}):\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`,
		);
	}
	return result;
}

const { addonFile, addonPath, bindingId } = findBuiltAddon();
const pkgMeta = JSON.parse(
	fs.readFileSync(path.join(pkgRoot, "package.json"), "utf8"),
);

const stageRoot = fs.mkdtempSync(
	path.join(os.tmpdir(), "sysprims-bun-compile-stage-"),
);
const runRoot = fs.mkdtempSync(
	path.join(os.tmpdir(), "sysprims-bun-compile-run-"),
);

try {
	const rootPkgDir = path.join(
		stageRoot,
		"node_modules",
		"@3leaps",
		"sysprims",
	);
	const rootDistDir = path.join(rootPkgDir, "dist");
	const platPkgDir = path.join(
		stageRoot,
		"node_modules",
		"@3leaps",
		`sysprims-${bindingId}`,
	);
	fs.mkdirSync(rootDistDir, { recursive: true });
	fs.mkdirSync(platPkgDir, { recursive: true });

	// Copy only compiled JS dist files (intentionally excluding dist/native/) to
	// match the published npm package layout.
	for (const entry of fs.readdirSync(distDir, { withFileTypes: true })) {
		if (entry.isFile() && (entry.name.endsWith(".js") || entry.name.endsWith(".d.ts"))) {
			fs.copyFileSync(
				path.join(distDir, entry.name),
				path.join(rootDistDir, entry.name),
			);
		}
	}
	fs.writeFileSync(
		path.join(rootPkgDir, "package.json"),
		JSON.stringify(
			{
				name: "@3leaps/sysprims",
				version: pkgMeta.version,
				main: "dist/index.js",
				types: "dist/index.d.ts",
				optionalDependencies: {
					[`@3leaps/sysprims-${bindingId}`]: pkgMeta.version,
				},
			},
			null,
			2,
		),
	);

	fs.copyFileSync(addonPath, path.join(platPkgDir, addonFile));
	fs.writeFileSync(
		path.join(platPkgDir, "package.json"),
		JSON.stringify(
			{
				name: `@3leaps/sysprims-${bindingId}`,
				version: pkgMeta.version,
				main: addonFile,
			},
			null,
			2,
		),
	);

	const entryFile = path.join(stageRoot, "smoke.ts");
	fs.writeFileSync(
		entryFile,
		`import { SignalManager, exitCodeInfo, resolveSignal } from "@3leaps/sysprims";

async function main() {
	const ok = exitCodeInfo(0);
	const sig = resolveSignal("SIGTERM");
	const manager = new SignalManager({
		grace_ms: { term: 100 },
	});
	const readiness = manager.start();
	manager.close();
	await manager.wait();
	console.log(
		JSON.stringify({
			exitCodeName: ok.name,
			signalId: sig.id,
			subscribedCount: readiness.subscribed.length,
			skippedCount: readiness.skipped.length,
		}),
	);
}

main().catch((err) => {
	console.error(err);
	process.exit(1);
});
`,
	);

	const exeName =
		process.platform === "win32" ? "sysprims-smoke.exe" : "sysprims-smoke";
	const outExe = path.join(runRoot, exeName);
	mustRun("bun", ["build", "--compile", entryFile, "--outfile", outExe], {
		cwd: stageRoot,
	});

	// Remove the entire staging tree so the binary cannot fall back to staged node_modules.
	fs.rmSync(stageRoot, { recursive: true, force: true });

	// On macOS arm64, `bun build --compile` executables can fail `codesign --verify`
	// (and exit with SIGKILL on Bun 1.3.3) until ad-hoc re-signed. Run unmodified
	// when `codesign --verify` already passes, and apply the documented ad-hoc
	// signing step when verification fails.
	if (process.platform === "darwin") {
		const verify = spawnSync("codesign", ["--verify", outExe], {
			encoding: "utf8",
		});
		if (verify.status !== 0 || verify.signal !== null) {
			console.log(
				"[info] darwin compiled binary failed codesign --verify; applying documented ad-hoc signature (codesign --force --sign -)",
			);
			mustRun("codesign", ["--force", "--sign", "-", outExe]);
			mustRun("codesign", ["--verify", outExe]);
		}
	}

	const runRes = mustRun(outExe, [], { cwd: runRoot });
	const parsed = JSON.parse(runRes.stdout.trim());
	assert.equal(parsed.exitCodeName, "EXIT_SUCCESS");
	assert.equal(parsed.signalId, "term");
	assert.ok(
		parsed.subscribedCount + parsed.skippedCount >= 1,
		`expected SignalManager readiness entries, got ${runRes.stdout}`,
	);
	console.log(
		`[ok] bun build --compile smoke passed for ${bindingId}: ${runRes.stdout.trim()}`,
	);
} finally {
	fs.rmSync(stageRoot, { recursive: true, force: true });
	fs.rmSync(runRoot, { recursive: true, force: true });
}
