import assert from "node:assert/strict";
import test from "node:test";
import {
	runWithTimeout,
	SIGTERM,
	SysprimsError,
	SysprimsErrorCode,
} from "../src";

function exitCommand(code: number): { command: string; args: string[] } {
	if (process.platform === "win32") {
		return { command: "cmd.exe", args: ["/C", `exit ${code}`] };
	}
	return { command: "sh", args: ["-c", `exit ${code}`] };
}

function sleepCommand(): { command: string; args: string[] } {
	if (process.platform === "win32") {
		return {
			command: process.execPath,
			args: ["-e", "setTimeout(() => {}, 30000)"],
		};
	}
	return { command: "sleep", args: ["30"] };
}

test("runWithTimeout: completes normally with exit code 0", async () => {
	const { command, args } = exitCommand(0);
	const result = await runWithTimeout(command, args, {
		timeoutMs: 10_000,
		killAfterMs: 150,
	});
	assert.equal(result.status, "completed");
	assert.equal(result.exit_code, 0);
	assert.equal(result.signal_sent, undefined);
	assert.equal(result.escalated, undefined);
});

test("runWithTimeout: propagates non-zero exit code", async () => {
	const { command, args } = exitCommand(42);
	const result = await runWithTimeout(command, args, {
		timeoutMs: 10_000,
		killAfterMs: 150,
	});
	assert.equal(result.status, "completed");
	assert.equal(result.exit_code, 42);
});

test("runWithTimeout: terminates timed-out child without blocking event loop", async () => {
	let ticks = 0;
	const interval = setInterval(() => {
		ticks += 1;
	}, 20);

	try {
		const { command, args } = sleepCommand();
		const result = await runWithTimeout(command, args, {
			timeoutMs: 150,
			killAfterMs: 150,
			signal: SIGTERM,
		});
		assert.equal(result.status, "timed_out");
		assert.equal(typeof result.signal_sent, "number");
		assert.equal(typeof result.escalated, "boolean");
		assert.ok(
			result.tree_kill_reliability === "guaranteed" ||
				result.tree_kill_reliability === "unproven" ||
				result.tree_kill_reliability === "best_effort",
		);
		assert.ok(
			ticks > 0,
			`expected event loop to tick while runWithTimeout ran, got ${ticks}`,
		);
	} finally {
		clearInterval(interval);
	}
});

test("runWithTimeout: rejects invalid arguments cleanly", async () => {
	await assert.rejects(
		() => runWithTimeout("", [], { timeoutMs: 1000 }),
		(err: unknown) =>
			err instanceof SysprimsError &&
			err.code === SysprimsErrorCode.InvalidArgument,
	);
	await assert.rejects(
		() =>
			runWithTimeout(process.execPath, ["-e", "process.exit(0)"], {
				timeoutMs: -1,
			}),
		(err: unknown) =>
			err instanceof SysprimsError &&
			err.code === SysprimsErrorCode.InvalidArgument,
	);
	await assert.rejects(
		() =>
			runWithTimeout(process.execPath, ["-e", "process.exit(0)"], {
				timeoutMs: 1000,
				signal: 0,
			}),
		(err: unknown) =>
			err instanceof SysprimsError &&
			err.code === SysprimsErrorCode.InvalidArgument,
	);
	await assert.rejects(
		() =>
			runWithTimeout(process.execPath, ["-e", "process.exit(0)"], {
				timeoutMs: 1000,
				signal: -1,
			}),
		(err: unknown) =>
			err instanceof SysprimsError &&
			err.code === SysprimsErrorCode.InvalidArgument,
	);
	await assert.rejects(
		() =>
			runWithTimeout(process.execPath, ["-e", "process.exit(0)"], {
				timeoutMs: 1000,
				signal: 999,
			}),
		(err: unknown) =>
			err instanceof SysprimsError &&
			err.code === SysprimsErrorCode.InvalidArgument,
	);
	await assert.rejects(
		() =>
			runWithTimeout(process.execPath, ["-e", "process.exit(0)"], {
				timeoutMs: 1000,
				grouping: "bogus" as "group_by_default",
			}),
		(err: unknown) =>
			err instanceof SysprimsError &&
			err.code === SysprimsErrorCode.InvalidArgument,
	);
});
