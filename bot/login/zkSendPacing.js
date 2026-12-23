"use strict";

/**
 * ZK Bot — human-like send pacing (by ZK Zihad).
 *
 * v2.9.28 anti-suspension hardening. A human does not send 30
 * messages in one second across ten chats; burst sending is
 * one of the behaviours Facebook's anti-spam systems score.
 * This pacer sits in front of the engine's sendMessage (the
 * single choke point in fb-chat-api/zkEngine.js) and shapes
 * bursts without slowing normal use:
 *
 *   - per thread: sends are serialized with at least
 *     perThreadMinMs (default 1200ms since v2.9.90) between
 *     send starts;
 *   - globally: a token bucket allows perMinute sends
 *     (default 12 since v2.9.90) with a small burst capacity
 *     (default 5),
 *     refilling continuously — excess sends queue instead of
 *     firing;
 *   - a lone send (the normal case: one command, one reply)
 *     always proceeds immediately: tokens are available and
 *     the thread is idle, so fast commands stay fast. Pacing
 *     only ever delays bursts.
 *
 * The queue is FIFO per thread; different threads only
 * contend on the global bucket. acquire() never rejects —
 * pacing must not break a reply, it only orders it.
 *
 * Config: config.antiSuspend.sendPacing =
 *   { enabled, perThreadMs, perMinute, burst }
 * Clock and timers are injectable for tests.
 */

// v3.0.0: slower, more human pacing after the 2026-12-21
// checkpoint — >= 2000ms between sends in a thread, <= 8
// sends/minute globally, burst 3.
const DEFAULT_PER_THREAD_MS = 2000;
const DEFAULT_PER_MINUTE = 8;
const DEFAULT_BURST = 3;
// v3.0.0: typing indicators are Facebook-visible signals too —
// at most one typing-on per thread per 8s (was 5s).
const TYPING_MIN_GAP_MS = 8000;
// Bounded queue: a non-command send that waited longer
// than the TTL in the pacing queue is stale — dropping it
// from the queue (resolve { dropped: true }, no token
// spent) drains the backlog instead of bursting minutes-
// old messages at Facebook. At most MAX_QUEUE non-command
// sends may pend; excess drops immediately the same way.
// Command replies (acquire(id, { command: true })) are
// exempt from both — a user is waiting on those.
const DEFAULT_QUEUE_TTL_MS = 120 * 1000;
const DEFAULT_MAX_QUEUE = 100;

function pacingConfig(config) {
	const anti = config && typeof config === "object" && config.antiSuspend && typeof config.antiSuspend === "object"
		? config.antiSuspend
		: {};
	const sp = anti.sendPacing && typeof anti.sendPacing === "object" ? anti.sendPacing : {};
	const perThreadMs = Number(sp.perThreadMs);
	const perMinute = Number(sp.perMinute);
	const burst = Number(sp.burst);
	return {
		enabled: sp.enabled !== false,
		perThreadMs: Number.isFinite(perThreadMs) && perThreadMs >= 0 ? perThreadMs : DEFAULT_PER_THREAD_MS,
		perMinute: Number.isFinite(perMinute) && perMinute > 0 ? perMinute : DEFAULT_PER_MINUTE,
		burst: Number.isFinite(burst) && burst >= 1 ? Math.floor(burst) : DEFAULT_BURST
	};
}

function createSendPacer(options = {}) {
	const cfg = pacingConfig(options.config);
	const perThreadMs = Number.isFinite(options.perThreadMs) ? options.perThreadMs : cfg.perThreadMs;
	const perMinute = Number.isFinite(options.perMinute) && options.perMinute > 0 ? options.perMinute : cfg.perMinute;
	const burst = Number.isFinite(options.burst) && options.burst >= 1 ? Math.floor(options.burst) : cfg.burst;
	const enabled = options.enabled !== undefined ? Boolean(options.enabled) : cfg.enabled;
	const now = typeof options.now === "function" ? options.now : Date.now;
	const setTimeoutFn = options.setTimeoutFn || setTimeout;

	const refillPerMs = perMinute / 60000;
	let tokens = burst;
	let lastRefillAt = now();
	const queueTtlMs = Number.isFinite(options.queueTtlMs) && options.queueTtlMs > 0
		? options.queueTtlMs
		: DEFAULT_QUEUE_TTL_MS;
	const maxQueue = Number.isFinite(options.maxQueue) && options.maxQueue >= 1
		? Math.floor(options.maxQueue)
		: DEFAULT_MAX_QUEUE;
	const threadChains = new Map(); // threadID -> tail promise
	const threadLastStartAt = new Map(); // threadID -> last send-start ms
	const threadPending = new Map(); // threadID -> queued acquire count
	let pendingAcquires = 0;

	// Prune idle threads: no queued acquire and the
	// per-thread gap already satisfied, so forgetting the
	// last-start cannot let a burst through. Keeps the
	// maps bounded by recently-active threads.
	function pruneIdleThreads() {
		const t = now();
		for (const key of threadChains.keys()) {
			if ((threadPending.get(key) || 0) > 0)
				continue;
			const lastStart = threadLastStartAt.get(key) || 0;
			if (t - lastStart >= perThreadMs) {
				threadChains.delete(key);
				threadLastStartAt.delete(key);
				threadPending.delete(key);
			}
		}
	}

	function refill() {
		const t = now();
		const elapsed = t - lastRefillAt;
		if (elapsed > 0) {
			tokens = Math.min(burst, tokens + elapsed * refillPerMs);
			lastRefillAt = t;
		}
	}

	function wait(ms) {
		if (!(ms > 0)) return Promise.resolve();
		return new Promise((resolve) => {
			const timer = setTimeoutFn(resolve, ms);
			if (timer && typeof timer.unref === "function") timer.unref();
		});
	}

	/**
	 * Wait until one global token is available, then consume it.
	 * Concurrent waiters are serialized through a promise chain
	 * so tokens are handed out in arrival order.
	 */
	let tokenChain = Promise.resolve();
	// deadlineMs (optional): give up (resolve false, no
	// token spent) once the deadline passes — stale
	// non-command sends leave the queue instead of holding
	// the token chain. No deadline = wait as before.
	function takeToken(deadlineMs) {
		const take = tokenChain.then(async () => {
			for (;;) {
				refill();
				if (tokens >= 1) {
					tokens -= 1;
					return true;
				}
				if (deadlineMs && now() >= deadlineMs)
					return false;
				const deficitMs = Math.ceil((1 - tokens) / refillPerMs);
				const waitMs = deadlineMs
					? Math.min(Math.max(1, deficitMs), Math.max(1, deadlineMs - now()))
					: Math.max(1, deficitMs);
				await wait(waitMs);
			}
		});
		// Keep the chain alive even if a waiter somehow fails.
		tokenChain = take.catch(() => {});
		return take;
	}

	/**
	 * Acquire permission to start one send to `threadID`.
	 * Resolves { dropped: false } when the send may start,
	 * or { dropped: true, reason } when a stale/over-cap
	 * non-command send was dropped from the bounded queue
	 * (callers that must deliver ignore the flag and send;
	 * callers that can skip, skip). Never rejects.
	 * options: { command: true } exempts stale/cap drops.
	 */
	function acquire(threadID, acquireOptions = {}) {
		if (!enabled) return Promise.resolve({ dropped: false });
		const isCommand = Boolean(acquireOptions && (acquireOptions.command === true || acquireOptions.priority === "command"));
		if (!isCommand && pendingAcquires >= maxQueue)
			return Promise.resolve({ dropped: true, reason: "queue-full" });
		pruneIdleThreads();
		const key = String(threadID || "");
		const enqueuedAt = now();
		const deadlineMs = isCommand ? null : enqueuedAt + queueTtlMs;
		pendingAcquires += 1;
		threadPending.set(key, (threadPending.get(key) || 0) + 1);
		const previous = threadChains.get(key) || Promise.resolve();
		const turn = previous.then(async () => {
			try {
				if (deadlineMs && now() >= deadlineMs)
					return { dropped: true, reason: "stale" };
				const lastStart = threadLastStartAt.get(key) || 0;
				const gapWait = lastStart + perThreadMs - now();
				if (gapWait > 0) await wait(gapWait);
				if (deadlineMs && now() >= deadlineMs)
					return { dropped: true, reason: "stale" };
				const gotToken = await takeToken(deadlineMs);
				if (!gotToken)
					return { dropped: true, reason: "stale" };
				threadLastStartAt.set(key, now());
				return { dropped: false };
			} finally {
				pendingAcquires -= 1;
				const left = (threadPending.get(key) || 1) - 1;
				if (left > 0) threadPending.set(key, left);
				else threadPending.delete(key);
			}
		});
		// The stored tail never rejects, so one failed turn
		// cannot wedge the thread queue.
		threadChains.set(key, turn.catch(() => {}));
		return turn.catch(() => ({ dropped: false }));
	}

	/**
	 * v3.2.2: reactions/edits/unsends draw from their OWN
	 * lightweight bucket (30/min, burst 10), NOT the message
	 * bucket. v3.2.1 shared the 8/min burst-3 message bucket:
	 * every feedback command (⏳ react + send + ✅ react) ate
	 * 3 tokens, the bucket emptied, and successive sends queued
	 * 7.5s apart (live 8s→15s→30s escalation). Actions stay
	 * burst-bounded, but they can never starve message sends.
	 * Never rejects.
	 */
	const actionPerMinute = Number.isFinite(options.actionPerMinute) && options.actionPerMinute > 0 ? options.actionPerMinute : 30;
	const actionBurst = Number.isFinite(options.actionBurst) && options.actionBurst >= 1 ? Math.floor(options.actionBurst) : 10;
	const actionRefillPerMs = actionPerMinute / 60000;
	let actionTokens = actionBurst;
	let actionLastRefillAt = now();
	let actionChain = Promise.resolve();
	let pendingActions = 0;
	function takeActionToken(deadlineMs) {
		const take = actionChain.then(async () => {
			for (;;) {
				const t = now();
				const elapsed = t - actionLastRefillAt;
				if (elapsed > 0) {
					actionTokens = Math.min(actionBurst, actionTokens + elapsed * actionRefillPerMs);
					actionLastRefillAt = t;
				}
				if (actionTokens >= 1) {
					actionTokens -= 1;
					return true;
				}
				if (deadlineMs && now() >= deadlineMs)
					return false;
				const deficitMs = Math.max(1, Math.ceil((1 - actionTokens) / actionRefillPerMs));
				await wait(deadlineMs ? Math.min(deficitMs, Math.max(1, deadlineMs - now())) : deficitMs);
			}
		});
		actionChain = take.catch(() => {});
		return take;
	}
	function acquireGlobal(acquireOptions = {}) {
		if (!enabled) return Promise.resolve({ dropped: false });
		const isCommand = Boolean(acquireOptions && (acquireOptions.command === true || acquireOptions.priority === "command"));
		if (!isCommand && pendingActions >= maxQueue)
			return Promise.resolve({ dropped: true, reason: "queue-full" });
		pendingActions += 1;
		const deadlineMs = isCommand ? null : now() + queueTtlMs;
		return takeActionToken(deadlineMs)
			.then((got) => (got ? { dropped: false } : { dropped: true, reason: "stale" }))
			.catch(() => ({ dropped: false }))
			.finally(() => { pendingActions -= 1; });
	}

	function getState() {
		pruneIdleThreads();
		refill();
		const t = now();
		const actionElapsed = t - actionLastRefillAt;
		if (actionElapsed > 0) {
			actionTokens = Math.min(actionBurst, actionTokens + actionElapsed * actionRefillPerMs);
			actionLastRefillAt = t;
		}
		return {
			enabled,
			perThreadMs,
			perMinute,
			burst,
			tokens: Math.floor(tokens * 100) / 100,
			actionPerMinute,
			actionBurst,
			actionTokens: Math.floor(actionTokens * 100) / 100,
			threadsTracked: threadChains.size,
			pendingAcquires,
			pendingActions,
			queueTtlMs,
			maxQueue
		};
	}

	return { acquire, acquireGlobal, getState };
}

/**
 * v2.9.90 typing-indicator throttle: tryAcquire(threadID)
 * returns true (and records the send) when at least minGapMs
 * passed since the last typing-on for that thread; false when
 * the typing signal should be skipped. Typing-off is never
 * throttled (callers only gate typing-on). Never throws.
 */
function createTypingThrottler(options = {}) {
	const minGapMs = Number.isFinite(options.minGapMs) && options.minGapMs >= 0
		? options.minGapMs
		: TYPING_MIN_GAP_MS;
	const now = typeof options.now === "function" ? options.now : Date.now;
	const lastTypingAt = new Map(); // threadID -> last typing-on ms

	function pruneIdle() {
		const t = now();
		for (const [key, last] of lastTypingAt) {
			if (t - last >= minGapMs)
				lastTypingAt.delete(key);
		}
	}

	function tryAcquire(threadID) {
		const key = String(threadID || "");
		if (!key) return false;
		if (lastTypingAt.size > 500) pruneIdle();
		const t = now();
		const last = lastTypingAt.get(key) || 0;
		if (t - last < minGapMs) return false;
		lastTypingAt.set(key, t);
		return true;
	}

	function getState() {
		pruneIdle();
		return { minGapMs, threadsTracked: lastTypingAt.size };
	}

	return { tryAcquire, getState };
}

module.exports = {
	createSendPacer,
	createTypingThrottler,
	pacingConfig,
	DEFAULT_PER_THREAD_MS,
	DEFAULT_PER_MINUTE,
	DEFAULT_BURST,
	TYPING_MIN_GAP_MS,
	DEFAULT_QUEUE_TTL_MS,
	DEFAULT_MAX_QUEUE
};
