"use strict";

/**
 * FCA ZK engine — session-token refresh (original ZK code, v2.8.3).
 *
 * Why: an established Facebook session stays alive longer when its
 * page tokens (fb_dtsg & friends) and cookies are periodically
 * refreshed, instead of sitting untouched until Facebook expires
 * them and the bot has to re-login (login churn is what trips
 * checkpoints — see zkCheckpointQuiet). Other FCA arrangements
 * keep a token-refresh loop for the same reason; this is ZK Bot's
 * own implementation of that general idea.
 *
 * Behaviour (v2.9.90: failure-driven, no periodic timer):
 *   - NO periodic re-fetch. A healthy session is left alone —
 *     every token-surface fetch is Facebook-visible traffic,
 *     and poking a healthy session on a 30-minute metronome
 *     is surface the bot does not need (2026-12-20 checkpoint
 *     hardening).
 *   - when a GraphQL/API call fails with an AUTH-class error
 *     (the stale-token shape), notifyAuthFailure() runs ONE
 *     fb_dtsg re-fetch through the existing multi-surface
 *     extraction path (login.refreshFbDtsg), at most once per
 *     min-gap window (default 10 minutes;
 *     config.antiSuspend.tokenRefreshMs still resolves the
 *     gap ceiling and 0 still disables the refresher);
 *   - a checkpoint-class failure never triggers a refresh:
 *     it stops the refresher and hands over to recovery;
 *   - the refreshed appstate is persisted through the existing
 *     session-store mechanism (account.txt +
 *     database/zk-session-backups/latest.json) ONLY when the
 *     cookie set actually changed (one-way fingerprint compare);
 *   - refresh is skipped while checkpoint-quiet mode is active
 *     or while the MQTT listener is unhealthy — a flagged or
 *     half-dead session must not be poked;
 *   - single-flight (one refresh at a time) with a min-gap
 *     between failure-driven attempts, and failures are
 *     classified (network/auth/checkpoint) with sanitized logs;
 *   - auth/checkpoint failures stop the timer and hand over to
 *     the existing recovery path via onSessionDead — this module
 *     never retries a dead session on its own.
 *
 * Lifecycle is owned by the caller (fca-zk/index.js): start() on
 * healthy listen, stop() on stop_listen / session-dead / explicit
 * stopListening. No timer outlives stop().
 *
 * SECURITY: cookie/token VALUES are never logged. Change
 * detection uses a one-way sha256 fingerprint (same construction
 * as zkCheckpointQuiet.appStateFingerprint, so the persisted
 * quiet state can be evaluated against the live cookie set).
 */

const crypto = require("crypto");
const path = require("path");

let zkErrors = null;
try {
	zkErrors = require("../src/zkErrors");
} catch (_) {
	zkErrors = null;
}

const DEFAULT_TOKEN_REFRESH_MS = 6 * 60 * 60 * 1000; // v3.4.4: 6h — a 30m dtsg refresh was 48 FB hits/day; failure-driven refresh still covers a stale token
const MIN_TOKEN_REFRESH_MS = 60 * 1000; // sanity floor for positive overrides
// v2.9.90: failure-driven refresh attempts are spaced at
// least this far apart (a stale token needs one refresh, not
// a burst of them).
const AUTH_REFRESH_MIN_GAP_MS = 10 * 60 * 1000;
// Cookie keys persisted to account.txt/backup — mirrors
// filterKeysAppState in bot/login/login.js so both writers keep
// the same session shape.
const PERSIST_KEYS = ["c_user", "xs", "datr", "fr", "sb", "i_user"];

/**
 * Resolve the refresh interval from config:
 * config.antiSuspend.tokenRefreshMs (ms). 0 disables; missing or
 * invalid values fall back to the 6-hour default; positive
 * values are floored at 60s so a typo cannot turn the refresher
 * into a hammer.
 */
function resolveTokenRefreshMs(config) {
	const cfg = config && typeof config === "object" ? config : {};
	const anti = cfg.antiSuspend && typeof cfg.antiSuspend === "object" ? cfg.antiSuspend : {};
	const raw = anti.tokenRefreshMs;
	if (raw === 0 || raw === "0") return 0;
	const value = Number(raw);
	if (!Number.isFinite(value) || value < 0) return DEFAULT_TOKEN_REFRESH_MS;
	if (value === 0) return 0;
	return Math.max(Math.round(value), MIN_TOKEN_REFRESH_MS);
}

/**
 * One-way fingerprint of an appState (sha256 over sorted
 * "key=value" pairs). Identical construction to
 * zkCheckpointQuiet.appStateFingerprint so quiet state written by
 * login.js can be evaluated against the live cookie set. Returns
 * null for an empty/unusable appState. Never logs values.
 */
function appStateFingerprint(appState) {
	if (!Array.isArray(appState) || appState.length === 0) return null;
	const pairs = appState
		.map((item) => {
			if (!item || typeof item !== "object") return null;
			const key = item.key || item.name;
			if (!key || item.value === undefined || item.value === null || item.value === "") return null;
			return `${String(key)}=${String(item.value)}`;
		})
		.filter(Boolean)
		.sort();
	if (!pairs.length) return null;
	return crypto.createHash("sha256").update(pairs.join(";")).digest("hex");
}

function classify(err) {
	if (err && err.zkErrorClass) {
		return { class: err.zkErrorClass, message: safeMessage(err) };
	}
	if (zkErrors && typeof zkErrors.classifyError === "function") {
		try {
			const c = zkErrors.classifyError(err);
			return { class: c.class || "unknown", message: safeMessage(err) };
		} catch (_) {
			/* fall through */
		}
	}
	return { class: "unknown", message: safeMessage(err) };
}

function safeMessage(err) {
	let text = String((err && (err.message || err.error)) || err || "unknown error");
	if (zkErrors && typeof zkErrors.redactSecrets === "function") {
		try {
			text = zkErrors.redactSecrets(text);
		} catch (_) {
			/* keep raw short text */
		}
	}
	return text.replace(/https?:\/\/\S+/gi, "[url]").replace(/\s+/g, " ").trim().slice(0, 160);
}

/** Sanitized one-line diagnostic logger (deps.log or npmlog). */
function makeDiagLogger(deps) {
	const injected = deps && deps.log;
	return function diag(line) {
		const text = `[FCA ZK] ${line} (ZK Bot)`;
		try {
			if (typeof injected === "function") injected(text);
			else if (injected && typeof injected.info === "function") injected.info("fca-zk", text);
			else require("npmlog").info("fca-zk", text);
		} catch (_) {
			/* diagnostics must never break the refresher */
		}
	};
}

/**
 * Default quiet-mode probe: true while checkpoint-quiet mode is
 * active for the CURRENT cookie set (persisted state in
 * database/zk-session-backups/checkpoint-quiet.json). Best-effort:
 * any failure means "not quiet" — the refresher's other guards
 * (healthy listener, classified failures) still apply.
 */
function defaultIsQuietActive(getAppState) {
	try {
		const quiet = require("../../bot/login/zkCheckpointQuiet");
		const state = quiet.readQuietState();
		if (!state) return false;
		const fingerprint = appStateFingerprint(getAppState());
		return quiet.evaluateQuietState(state, fingerprint).action === "quiet";
	} catch (_) {
		return false;
	}
}

/**
 * Default persistence: the existing session store (atomic writes
 * to account.txt + database/zk-session-backups/latest.json).
 * Returns the store's { accountWritten, backupWritten } result.
 */
function defaultPersistAppState(appState) {
	const store = require("../../bot/login/zkSessionStore");
	return store.persistAppState({
		accountFile: path.join(__dirname, "..", "..", "account.txt"),
		appState,
		filterFn: (items) => items.filter((item) => PERSIST_KEYS.includes(item.key))
	});
}

/**
 * Create the token refresher.
 *
 * Required deps:
 *   refreshDtsg()        -> Promise<boolean> (login.refreshFbDtsg;
 *                           throws classified auth/checkpoint/network)
 *   getAppState()        -> current appstate array
 * Optional deps:
 *   intervalMs           resolved config value (0 disables;
	 *                        caps the failure-driven min-gap)
	 *   minGapMs             min spacing of auth-failure refreshes
	 *   now                  injectable clock
 *   config               used to resolve intervalMs when not given
 *   isListenerHealthy()  -> boolean (default: true)
 *   isQuietActive()      -> boolean (default: persisted quiet state)
 *   persistAppState(appState) -> { accountWritten, backupWritten }
 *   onSessionDead(classifiedErr)  recovery handover for auth/checkpoint
 *   log, setTimeoutFn, clearTimeoutFn, randomFn  (test seams)
 */
function createTokenRefresher(deps = {}) {
	const diag = makeDiagLogger(deps);
	const intervalMs = deps.intervalMs != null
		? resolveTokenRefreshMs({ antiSuspend: { tokenRefreshMs: deps.intervalMs } })
		: resolveTokenRefreshMs(deps.config);
	// v2.9.90: min gap between failure-driven refresh attempts.
	// The legacy interval config caps the gap (a small explicit
	// interval means a small gap); 0 disables entirely.
	const minGapMs = Number.isFinite(deps.minGapMs) && deps.minGapMs >= 0
		? deps.minGapMs
		: (intervalMs === 0 ? 0 : Math.min(intervalMs, AUTH_REFRESH_MIN_GAP_MS));
	const nowFn = typeof deps.now === "function" ? deps.now : Date.now;
	const refreshDtsg = typeof deps.refreshDtsg === "function" ? deps.refreshDtsg : async () => false;
	const getAppState = typeof deps.getAppState === "function" ? deps.getAppState : () => [];
	const isListenerHealthy = typeof deps.isListenerHealthy === "function" ? deps.isListenerHealthy : () => true;
	const isQuietActive = typeof deps.isQuietActive === "function"
		? deps.isQuietActive
		: () => defaultIsQuietActive(getAppState);
	const persistAppState = typeof deps.persistAppState === "function" ? deps.persistAppState : defaultPersistAppState;
	const onSessionDead = typeof deps.onSessionDead === "function" ? deps.onSessionDead : null;

	const state = {
		running: false,
		inFlight: false,
		lastRefreshAt: null,
		lastAttemptAt: null,
		lastResult: null,
		refreshCount: 0,
		persistCount: 0
	};

	// v2.9.90: start() only ARMS the failure-driven refresher —
	// it schedules no timer and touches Facebook zero times
	// while the session is healthy.
	function start() {
		if (intervalMs === 0) {
			diag("token-refresh disabled (config.antiSuspend.tokenRefreshMs=0)");
			return false;
		}
		if (state.running) return true;
		state.running = true;
		diag(`token-refresh armed mode=failure-driven minGapMs=${minGapMs}`);
		return true;
	}

	function stop(reason) {
		const wasRunning = state.running;
		state.running = false;
		if (wasRunning) diag(`token-refresh stopped${reason ? ` reason=${reason}` : ""}`);
		return wasRunning;
	}

	/**
	 * v2.9.90 entry point: an API/GraphQL call failed. Only an
	 * AUTH-class failure (stale-token shape) earns one refresh
	 * attempt, spaced by minGapMs. Checkpoint hands over to
	 * recovery without a refresh; other classes are ignored.
	 * Resolves with the refresh result or a skip reason.
	 */
	async function notifyAuthFailure(err) {
		if (intervalMs === 0) return { ok: false, skipped: "disabled" };
		if (!state.running) return { ok: false, skipped: "not-armed" };
		const classified = classify(err);
		if (classified.class === "checkpoint") {
			diag("token-refresh auth-failure class=checkpoint — no refresh, handing over to recovery");
			stop("session-dead:checkpoint");
			if (onSessionDead) {
				const dead = new Error(classified.message);
				dead.zkErrorClass = "checkpoint";
				dead.zkSessionDead = true;
				try { onSessionDead(dead); } catch (_) { /* handover must never throw */ }
			}
			return { ok: false, skipped: "checkpoint", class: "checkpoint" };
		}
		if (classified.class !== "auth")
			return { ok: false, skipped: "not-auth", class: classified.class };
		const t = nowFn();
		if (state.lastAttemptAt != null && t - state.lastAttemptAt < minGapMs) {
			diag(`token-refresh auth-failure skipped reason=min-gap nextInMs=${state.lastAttemptAt + minGapMs - t}`);
			return { ok: false, skipped: "min-gap", class: "auth" };
		}
		return refreshNow("auth-failure");
	}

	/**
	 * Run one refresh cycle now. Resolves (never rejects) with a
	 * result object: { ok, skipped?, class?, persisted?, changed? }.
	 */
	async function refreshNow(reason = "manual") {
		if (intervalMs === 0) return { ok: false, skipped: "disabled" };
		if (!state.running && reason === "auth-failure") return { ok: false, skipped: "not-armed" };
		if (state.inFlight) return { ok: false, skipped: "in-flight" };

		let quiet = false;
		try {
			quiet = Boolean(isQuietActive());
		} catch (_) {
			quiet = false;
		}
		if (quiet) {
			diag("token-refresh skipped reason=checkpoint-quiet");
			state.lastResult = { ok: false, skipped: "quiet" };
			return state.lastResult;
		}

		let healthy = false;
		try {
			healthy = Boolean(isListenerHealthy());
		} catch (_) {
			healthy = false;
		}
		if (!healthy) {
			diag("token-refresh skipped reason=listener-unhealthy");
			state.lastResult = { ok: false, skipped: "unhealthy" };
			return state.lastResult;
		}

		state.inFlight = true;
		state.lastAttemptAt = nowFn();
		const beforeFingerprint = appStateFingerprint(getAppState());
		try {
			const found = await refreshDtsg();
			state.lastRefreshAt = Date.now();
			state.refreshCount += 1;
			const appState = getAppState();
			const afterFingerprint = appStateFingerprint(appState);
			const changed = Boolean(afterFingerprint) && afterFingerprint !== beforeFingerprint;
			let persisted = false;
			if (changed) {
				const result = persistAppState(appState) || {};
				persisted = Boolean(result.accountWritten || result.backupWritten);
				if (persisted) state.persistCount += 1;
				diag(
					`token-refresh ok dtsgFound=${found ? "yes" : "no"} cookieChanged=yes ` +
					`persisted=${persisted ? "yes" : "no"} account=${result.accountWritten ? "yes" : "no"} backup=${result.backupWritten ? "yes" : "no"}`
				);
			} else {
				diag(`token-refresh ok dtsgFound=${found ? "yes" : "no"} cookieChanged=no persisted=no`);
			}
			state.lastResult = { ok: true, changed, persisted, dtsgFound: Boolean(found) };
			return state.lastResult;
		} catch (err) {
			const classified = classify(err);
			state.lastRefreshAt = Date.now();
			diag(`token-refresh failed class=${classified.class} msg=${classified.message}`);
			state.lastResult = { ok: false, class: classified.class };
			if (classified.class === "auth" || classified.class === "checkpoint") {
				// Session is dead: stop poking it and hand over to
				// the existing recovery path (zkEngine -> zkRecovery,
				// which honours checkpoint-quiet mode).
				stop(`session-dead:${classified.class}`);
				if (onSessionDead) {
					const dead = new Error(classified.message);
					dead.zkErrorClass = classified.class;
					dead.zkSessionDead = true;
					try {
						onSessionDead(dead);
					} catch (_) {
						/* handover must never throw back into the timer */
					}
				}
			}
			return state.lastResult;
		} finally {
			state.inFlight = false;
		}
	}

	function getState() {
		return {
			running: state.running,
			enabled: intervalMs !== 0,
			mode: "failure-driven",
			intervalMs,
			minGapMs,
			inFlight: state.inFlight,
			timerArmed: false, // v2.9.90: no periodic timer exists
			lastRefreshAt: state.lastRefreshAt,
			lastAttemptAt: state.lastAttemptAt,
			lastResult: state.lastResult,
			refreshCount: state.refreshCount,
			persistCount: state.persistCount
		};
	}

	return { start, stop, refreshNow, notifyAuthFailure, getState };
}

module.exports = {
	createTokenRefresher,
	resolveTokenRefreshMs,
	appStateFingerprint,
	DEFAULT_TOKEN_REFRESH_MS,
	MIN_TOKEN_REFRESH_MS,
	AUTH_REFRESH_MIN_GAP_MS,
	PERSIST_KEYS
};
