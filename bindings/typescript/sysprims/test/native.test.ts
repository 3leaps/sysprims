import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { SysprimsError, SysprimsErrorCode } from "../src/errors";
import { bindingIdForRuntime, loadNativeBinding } from "../src/native";

test("bindingIdForRuntime resolves all 7 supported platforms", () => {
	assert.equal(
		bindingIdForRuntime({ platform: "darwin", arch: "arm64" }),
		"darwin-arm64",
	);
	assert.equal(
		bindingIdForRuntime({
			platform: "linux",
			arch: "x64",
			isMusl: () => false,
		}),
		"linux-x64-gnu",
	);
	assert.equal(
		bindingIdForRuntime({
			platform: "linux",
			arch: "x64",
			isMusl: () => true,
		}),
		"linux-x64-musl",
	);
	assert.equal(
		bindingIdForRuntime({
			platform: "linux",
			arch: "arm64",
			isMusl: () => false,
		}),
		"linux-arm64-gnu",
	);
	assert.equal(
		bindingIdForRuntime({
			platform: "linux",
			arch: "arm64",
			isMusl: () => true,
		}),
		"linux-arm64-musl",
	);
	assert.equal(
		bindingIdForRuntime({ platform: "win32", arch: "x64" }),
		"win32-x64-msvc",
	);
	assert.equal(
		bindingIdForRuntime({ platform: "win32", arch: "arm64" }),
		"win32-arm64-msvc",
	);
});

test("bindingIdForRuntime throws typed NotSupported SysprimsError on unsupported hosts", () => {
	for (const runtime of [
		{ platform: "darwin", arch: "x64" },
		{ platform: "freebsd", arch: "x64" },
		{ platform: "linux", arch: "s390x", isMusl: () => false },
		{ platform: "win32", arch: "ia32" },
	]) {
		assert.throws(
			() => bindingIdForRuntime(runtime),
			(err: unknown) => {
				assert.ok(err instanceof SysprimsError);
				assert.equal(err.code, SysprimsErrorCode.NotSupported);
				assert.match(
					err.message,
					new RegExp(`${runtime.platform}/${runtime.arch}`),
				);
				return true;
			},
		);
	}
});

test("loadNativeBinding handles null packageRoot and throws typed ResourceUnavailable when addon is absent", () => {
	assert.throws(
		() =>
			loadNativeBinding(null, {
				runtime: { platform: "linux", arch: "x64", isMusl: () => false },
				requirePackage: (id) => {
					throw new Error(`Cannot find module '@3leaps/sysprims-${id}'`);
				},
			}),
		(err: unknown) => {
			assert.ok(err instanceof SysprimsError);
			assert.equal(err.code, SysprimsErrorCode.ResourceUnavailable);
			assert.match(err.message, /linux\/x64/);
			assert.match(err.message, /@3leaps\/sysprims-linux-x64-gnu/);
			return true;
		},
	);
});

test("importing package without native addon fails with typed SysprimsError naming platform on native call", () => {
	const pkgRoot = path.resolve(__dirname, "..", "..");
	const distDir = path.join(pkgRoot, "dist");
	const tmpDir = fs.mkdtempSync(
		path.join(os.tmpdir(), "sysprims-missing-addon-"),
	);
	try {
		const fakePkgDir = path.join(tmpDir, "node_modules", "@3leaps", "sysprims");
		const fakeDistDir = path.join(fakePkgDir, "dist");
		fs.mkdirSync(fakeDistDir, { recursive: true });
		for (const entry of fs.readdirSync(distDir, { withFileTypes: true })) {
			if (entry.isFile() && entry.name.endsWith(".js")) {
				fs.copyFileSync(
					path.join(distDir, entry.name),
					path.join(fakeDistDir, entry.name),
				);
			}
		}
		fs.writeFileSync(
			path.join(fakePkgDir, "package.json"),
			JSON.stringify({
				name: "@3leaps/sysprims",
				version: "0.0.0-test",
				main: "dist/index.js",
			}),
		);
		const probeScript = path.join(tmpDir, "probe.js");
		fs.writeFileSync(
			probeScript,
			[
				'const assert = require("node:assert/strict");',
				'const sp = require("@3leaps/sysprims");',
				"let caught = null;",
				"try { sp.exitCodeInfo(0); } catch (e) { caught = e; }",
				'assert.ok(caught instanceof sp.SysprimsError, "expected SysprimsError");',
				"assert.equal(caught.code, sp.SysprimsErrorCode.ResourceUnavailable);",
				"assert.ok(caught.message.includes(process.platform + '/' + process.arch), caught.message);",
				'assert.ok(caught.message.includes("@3leaps/sysprims-"), caught.message);',
			].join("\n"),
		);
		const res = spawnSync(process.execPath, [probeScript], {
			cwd: tmpDir,
			encoding: "utf8",
		});
		assert.equal(
			res.status,
			0,
			`probe failed (status=${res.status}):\nstdout: ${res.stdout}\nstderr: ${res.stderr}`,
		);
	} finally {
		fs.rmSync(tmpDir, { recursive: true, force: true });
	}
});
