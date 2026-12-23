// SPDX-License-Identifier: MIT OR Apache-2.0

/**
 * SignalManager and pure Rust-backed policy reducer for Node.js and Bun.
 *
 * The pure policy reducer (`SignalManagerReducer`) is bound once to the Rust
 * `sysprims_signal::manager` implementation. The host `SignalManager` owns
 * `process.on` / `process.off` listener registration (preserving unrelated
 * listeners), serialized event dispatch, grace timers, and isolated callback
 * execution.
 *
 * Importing this module or constructing `SignalManager` registers no listeners.
 */

import { isMainThread } from "node:worker_threads";
import { SignalManagerError } from "./errors";
import {
	callCatalog,
	loadSysprims,
	type RawSignalManagerReducerInstance,
	type SysprimsSignalManagerResult,
} from "./ffi";
import type {
	CatalogSignal,
	SignalManagerDiagnostic,
	SignalManagerDoubleTap,
	SignalManagerEvent,
	SignalManagerPolicy,
	SignalManagerReadiness,
	SignalManagerResolvedPolicy,
	SignalManagerState,
	SignalManagerStepResult,
} from "./types";

let activeManager: SignalManager | null = null;

function unwrapResult<T>(res: SysprimsSignalManagerResult): T {
	if (!res.ok) {
		throw new SignalManagerError(
			res.errorCode ?? "internal_error",
			res.errorMessage ?? res.errorCode ?? "signal manager error",
		);
	}
	return JSON.parse(res.dataJson as string) as T;
}

function assertNonNegativeInteger(value: unknown, name: string): number {
	if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
		throw new SignalManagerError(
			"invalid_argument",
			`${name} must be a non-negative integer`,
		);
	}
	return value;
}

function serializePolicy(policy?: SignalManagerPolicy): string {
	if (policy === undefined) {
		return "";
	}
	if (policy === null || typeof policy !== "object" || Array.isArray(policy)) {
		throw new SignalManagerError(
			"invalid_argument",
			"policy must be an object or undefined",
		);
	}
	if (policy.subscriptions !== undefined) {
		if (!Array.isArray(policy.subscriptions)) {
			throw new SignalManagerError(
				"invalid_argument",
				"policy.subscriptions must be an array of strings",
			);
		}
		for (let i = 0; i < policy.subscriptions.length; i++) {
			if (typeof policy.subscriptions[i] !== "string") {
				throw new SignalManagerError(
					"invalid_argument",
					`policy.subscriptions[${i}] must be a string`,
				);
			}
		}
	}
	if (policy.double_tap !== undefined && policy.double_tap !== null) {
		if (
			typeof policy.double_tap !== "object" ||
			Array.isArray(policy.double_tap)
		) {
			throw new SignalManagerError(
				"invalid_argument",
				"policy.double_tap must be an object or null",
			);
		}
		assertNonNegativeInteger(
			policy.double_tap.window_ms,
			"policy.double_tap.window_ms",
		);
		if (
			typeof policy.double_tap.exit_code !== "number" ||
			!Number.isInteger(policy.double_tap.exit_code)
		) {
			throw new SignalManagerError(
				"invalid_argument",
				"policy.double_tap.exit_code must be an integer",
			);
		}
	}
	if (policy.grace_ms !== undefined) {
		if (
			policy.grace_ms === null ||
			typeof policy.grace_ms !== "object" ||
			Array.isArray(policy.grace_ms)
		) {
			throw new SignalManagerError(
				"invalid_argument",
				"policy.grace_ms must be an object",
			);
		}
		if (policy.grace_ms.int !== undefined && policy.grace_ms.int !== null) {
			assertNonNegativeInteger(policy.grace_ms.int, "policy.grace_ms.int");
		}
		if (policy.grace_ms.term !== undefined && policy.grace_ms.term !== null) {
			assertNonNegativeInteger(policy.grace_ms.term, "policy.grace_ms.term");
		}
	}
	return JSON.stringify(policy);
}

/**
 * Return the pinned catalog defaults for `int` double-tap (`{ window_ms, exit_code }`).
 */
export function signalManagerDoubleTapDefaults(): SignalManagerDoubleTap {
	const lib = loadSysprims();
	return unwrapResult<SignalManagerDoubleTap>(
		lib.sysprimsSignalManagerDoubleTapDefaults(),
	);
}

/**
 * Pure, deterministic Rust-backed signal manager policy reducer.
 */
export class SignalManagerReducer {
	private readonly raw: RawSignalManagerReducerInstance;

	constructor(policy?: SignalManagerPolicy) {
		const policyJson = serializePolicy(policy);
		const lib = loadSysprims();
		unwrapResult<SignalManagerResolvedPolicy>(
			lib.sysprimsSignalManagerValidatePolicy(policyJson),
		);
		this.raw = lib.RawSignalManagerReducer.create(policyJson);
	}

	/** Return the canonical validated policy. */
	public policy(): SignalManagerResolvedPolicy {
		return JSON.parse(this.raw.policyJson()) as SignalManagerResolvedPolicy;
	}

	/** Return a snapshot of the current reducer state. */
	public state(): SignalManagerState {
		return JSON.parse(this.raw.stateJson()) as SignalManagerState;
	}

	/**
	 * Apply one event to the reducer, returning `{ state, effects }`.
	 *
	 * On error, throws `SignalManagerError` and leaves reducer state unchanged.
	 */
	public step(event: SignalManagerEvent): SignalManagerStepResult {
		if (!event || typeof event !== "object" || Array.isArray(event)) {
			throw new SignalManagerError(
				"invalid_argument",
				"event must be an object",
			);
		}
		assertNonNegativeInteger(
			(event as { now_ms?: unknown }).now_ms,
			"event.now_ms",
		);
		return unwrapResult<SignalManagerStepResult>(
			this.raw.step(JSON.stringify(event)),
		);
	}
}

function resolveNodeSignalName(signalId: string): NodeJS.Signals {
	if (process.platform === "win32") {
		if (signalId === "int") return "SIGINT";
		if (signalId === "quit") return "SIGBREAK";
		if (signalId === "term") return "SIGTERM";
		throw new SignalManagerError(
			"unsupported_signal",
			`signal '${signalId}' cannot be received on Windows`,
		);
	}
	const lib = loadSysprims();
	const entry = callCatalog(() =>
		lib.sysprimsCatalogResolveSignal(signalId),
	) as CatalogSignal | null;
	if (!entry?.name) {
		throw new SignalManagerError(
			"unsupported_signal",
			`signal '${signalId}' is not supported on this platform`,
		);
	}
	const sigName = entry.name.startsWith("SIG")
		? entry.name
		: `SIG${entry.name}`;
	return sigName as NodeJS.Signals;
}

export type SignalHandler = (signalId: string) => void | Promise<void>;
export type ShutdownHook = (signalId: string) => void | Promise<void>;
export type ReloadHook = () => void | Promise<void>;
export type DiagnosticSink = (diagnostic: SignalManagerDiagnostic) => void;
export type ExitAdapter = (code: number) => void;

/**
 * Host-runtime signal manager backed by the Rust policy reducer.
 *
 * Construction is inert. Call `start()` to attach `process.on` listeners
 * (preserving unrelated listeners) and `stop()` / `close()` for idempotent
 * teardown.
 */
export class SignalManager {
	private readonly reducer: SignalManagerReducer;
	private readonly resolvedPolicy: SignalManagerResolvedPolicy;

	private started = false;
	private stoppedBeforeStart = false;
	private closed = false;
	private startHrNs = 0n;

	private readonly signalHandlers = new Map<string, SignalHandler[]>();
	private readonly shutdownHooks: ShutdownHook[] = [];
	private readonly reloadHooks: ReloadHook[] = [];
	private readonly diagnosticSinks: DiagnosticSink[] = [];
	private exitAdapter: ExitAdapter | null = null;

	private readonly attachedListeners: Array<[NodeJS.Signals, () => void]> = [];
	private readonly eventQueue: SignalManagerEvent[] = [];
	private draining = false;
	private graceTimer: ReturnType<typeof setTimeout> | null = null;
	private callbackChain: Promise<void> = Promise.resolve();

	private readonly donePromise: Promise<void>;
	private resolveDone!: () => void;

	constructor(policy?: SignalManagerPolicy) {
		this.reducer = new SignalManagerReducer(policy);
		this.resolvedPolicy = this.reducer.policy();
		this.donePromise = new Promise<void>((resolve) => {
			this.resolveDone = resolve;
		});
	}

	/** Return the canonical validated policy. */
	public policy(): SignalManagerResolvedPolicy {
		return {
			subscriptions: [...this.resolvedPolicy.subscriptions],
			double_tap: this.resolvedPolicy.double_tap
				? { ...this.resolvedPolicy.double_tap }
				: null,
			grace_ms: { ...this.resolvedPolicy.grace_ms },
		};
	}

	/** Return a snapshot of the current reducer state. */
	public state(): SignalManagerState {
		return this.reducer.state();
	}

	/** Register a handler for a subscribed catalog signal id. */
	public on(signalId: string, handler: SignalHandler): void {
		if (typeof signalId !== "string" || signalId.length === 0) {
			throw new SignalManagerError(
				"invalid_argument",
				"signalId must be a non-empty string",
			);
		}
		if (typeof handler !== "function") {
			throw new SignalManagerError(
				"invalid_argument",
				"handler must be a function",
			);
		}
		if (!this.resolvedPolicy.subscriptions.includes(signalId)) {
			throw new SignalManagerError(
				"not_subscribed",
				`signal '${signalId}' is not subscribed by this manager's policy`,
			);
		}
		resolveNodeSignalName(signalId);
		const list = this.signalHandlers.get(signalId) ?? [];
		list.push(handler);
		this.signalHandlers.set(signalId, list);
	}

	/** Register a shutdown hook invoked when shutdown is requested. */
	public onShutdown(hook: ShutdownHook): void {
		if (typeof hook !== "function") {
			throw new SignalManagerError(
				"invalid_argument",
				"hook must be a function",
			);
		}
		this.shutdownHooks.push(hook);
	}

	/** Register a reload hook invoked when `hup` requests reload. */
	public onReload(hook: ReloadHook): void {
		if (typeof hook !== "function") {
			throw new SignalManagerError(
				"invalid_argument",
				"hook must be a function",
			);
		}
		this.reloadHooks.push(hook);
	}

	/** Register a diagnostic sink for typed lifecycle diagnostics. */
	public onDiagnostic(sink: DiagnosticSink): void {
		if (typeof sink !== "function") {
			throw new SignalManagerError(
				"invalid_argument",
				"sink must be a function",
			);
		}
		this.diagnosticSinks.push(sink);
	}

	/** Install (or clear) the opt-in exit adapter for `force_exit_requested`. */
	public setExitAdapter(adapter: ExitAdapter | null): void {
		if (adapter !== null && typeof adapter !== "function") {
			throw new SignalManagerError(
				"invalid_argument",
				"exitAdapter must be a function or null",
			);
		}
		this.exitAdapter = adapter;
	}

	private nowMs(): number {
		if (this.startHrNs === 0n) {
			return 0;
		}
		const delta = process.hrtime.bigint() - this.startHrNs;
		return delta <= 0n ? 0 : Number(delta / 1_000_000n);
	}

	/**
	 * Attach `process.on` listeners for subscribed signals and begin dispatching.
	 *
	 * Enforces one active `SignalManager` per process and rolls back all
	 * listeners on failure. Preserves unrelated `process` listeners.
	 */
	public start(): SignalManagerReadiness {
		if (!isMainThread) {
			throw new SignalManagerError(
				"main_thread_required",
				"SignalManager.start() must be called on the main thread",
			);
		}
		if (this.stoppedBeforeStart || this.closed) {
			throw new SignalManagerError("stopped", "signal manager is stopped");
		}
		if (this.started) {
			throw new SignalManagerError(
				"already_active",
				"signal manager is already started",
			);
		}
		if (activeManager !== null) {
			throw new SignalManagerError(
				"already_active",
				"another SignalManager is already active in this process",
			);
		}

		const subscriptions = this.resolvedPolicy.subscriptions;
		if (subscriptions.length === 0) {
			throw new SignalManagerError(
				"empty_subscriptions",
				"subscription set is empty",
			);
		}

		const resolved: Array<[string, NodeJS.Signals]> = subscriptions.map(
			(id) => [id, resolveNodeSignalName(id)],
		);

		activeManager = this;
		this.startHrNs = process.hrtime.bigint();

		const subscribed: string[] = [];
		try {
			for (const [sigId, sigName] of resolved) {
				const listener = () => {
					if (this.closed) return;
					this.enqueueEvent({
						type: "signal",
						id: sigId,
						now_ms: this.nowMs(),
					});
				};
				process.on(sigName, listener);
				this.attachedListeners.push([sigName, listener]);
				subscribed.push(sigId);
			}
		} catch (err) {
			this.detachListeners();
			if (activeManager === this) {
				activeManager = null;
			}
			throw err;
		}

		this.started = true;
		return { subscribed, skipped: [] };
	}

	/** Request manager stop. Sticky before start, idempotent, non-blocking. */
	public stop(): void {
		if (!this.started) {
			this.stoppedBeforeStart = true;
			this.closed = true;
			this.resolveDone();
			return;
		}
		if (this.closed) {
			return;
		}
		this.enqueueEvent({ type: "stop", now_ms: this.nowMs() });
	}

	/** Return a Promise that resolves once the manager reaches `stopped`. */
	public wait(): Promise<void> {
		if (this.closed) {
			return this.donePromise;
		}
		// Keep the event loop alive while an explicit waiter is pending, since
		// Node/libuv signal watchers are unref'd by default.
		const keepAlive = setInterval(() => {}, 60_000);
		return this.donePromise.finally(() => {
			clearInterval(keepAlive);
		});
	}

	/** Idempotent teardown: stops, clears timers, detaches own listeners. */
	public close(): void {
		this.stop();
		this.releaseResources();
	}

	public [Symbol.dispose](): void {
		this.close();
	}

	private enqueueEvent(event: SignalManagerEvent): void {
		this.eventQueue.push(event);
		if (this.draining) {
			return;
		}
		this.drainQueue();
	}

	private drainQueue(): void {
		this.draining = true;
		try {
			while (this.eventQueue.length > 0) {
				const event = this.eventQueue.shift() as SignalManagerEvent;
				let stepResult: SignalManagerStepResult;
				try {
					stepResult = this.reducer.step(event);
				} catch (err) {
					const code =
						err instanceof SignalManagerError
							? err.reasonCode
							: "internal_error";
					this.emitDiagnostic({
						kind: "reduce_failed",
						error_code: code,
					});
					continue;
				}

				let stopped = false;
				for (const eff of stepResult.effects) {
					if (eff.effect === "deliver") {
						this.enqueueDeliver(eff.signal);
					} else if (eff.effect === "reload_requested") {
						this.enqueueReload();
					} else if (eff.effect === "shutdown_requested") {
						this.enqueueShutdown(eff.signal);
					} else if (eff.effect === "force_exit_requested") {
						this.emitDiagnostic({
							kind: "force_exit_requested",
							code: eff.code,
							reason: eff.reason,
						});
						if (this.exitAdapter !== null) {
							try {
								this.exitAdapter(eff.code);
							} catch {
								this.emitDiagnostic({
									kind: "exit_adapter_failed",
									code: eff.code,
								});
							}
						}
					} else if (eff.effect === "listener_stopped") {
						stopped = true;
						this.releaseResources();
					}
				}

				if (stopped || stepResult.state.phase === "stopped") {
					this.releaseResources();
					this.eventQueue.length = 0;
					break;
				}
				this.scheduleGraceTimer(stepResult.state);
			}
		} finally {
			this.draining = false;
		}
	}

	private scheduleGraceTimer(state: SignalManagerState): void {
		this.clearGraceTimer();
		if (
			state.phase === "shutting_down" &&
			typeof state.deadline_ms === "number"
		) {
			const delayMs = Math.max(0, state.deadline_ms - this.nowMs());
			this.graceTimer = setTimeout(() => {
				this.graceTimer = null;
				if (!this.closed) {
					this.enqueueEvent({ type: "tick", now_ms: this.nowMs() });
				}
			}, delayMs);
		}
	}

	private clearGraceTimer(): void {
		if (this.graceTimer !== null) {
			clearTimeout(this.graceTimer);
			this.graceTimer = null;
		}
	}

	private detachListeners(): void {
		while (this.attachedListeners.length > 0) {
			const entry = this.attachedListeners.pop();
			if (entry) {
				process.off(entry[0], entry[1]);
			}
		}
	}

	private releaseResources(): void {
		this.closed = true;
		this.clearGraceTimer();
		this.detachListeners();
		if (activeManager === this) {
			activeManager = null;
		}
		this.resolveDone();
	}

	private emitDiagnostic(diag: SignalManagerDiagnostic): void {
		for (const sink of [...this.diagnosticSinks]) {
			try {
				sink({ ...diag });
			} catch {
				// Diagnostics sinks are isolated.
			}
		}
	}

	private enqueueDeliver(signalId: string): void {
		const handlers = [...(this.signalHandlers.get(signalId) ?? [])];
		if (handlers.length === 0) return;
		this.callbackChain = this.callbackChain.then(async () => {
			for (const handler of handlers) {
				try {
					await handler(signalId);
				} catch {
					this.emitDiagnostic({
						kind: "handler_failed",
						signal: signalId,
					});
				}
			}
		});
	}

	private enqueueReload(): void {
		const hooks = [...this.reloadHooks];
		if (hooks.length === 0) return;
		this.callbackChain = this.callbackChain.then(async () => {
			for (const hook of hooks) {
				try {
					await hook();
				} catch {
					this.emitDiagnostic({ kind: "reload_hook_failed" });
				}
			}
		});
	}

	private enqueueShutdown(signalId: string): void {
		const hooks = [...this.shutdownHooks];
		this.callbackChain = this.callbackChain.then(async () => {
			for (const hook of hooks) {
				try {
					await hook(signalId);
				} catch {
					this.emitDiagnostic({
						kind: "shutdown_hook_failed",
						signal: signalId,
					});
				}
			}
			if (!this.closed) {
				this.enqueueEvent({
					type: "shutdown_complete",
					now_ms: this.nowMs(),
				});
			}
		});
	}
}
