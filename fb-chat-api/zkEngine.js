"use strict";

/**
 * FCA ZK engine adapter (by ZK Zihad)
 *
 * v2.9.87: the nx package and the nx engine were removed
 * at ZK Zihad's request (remove the nx package, only
 * FCA ZK thakbe"). FCA ZK (fb-chat-api/fca-zk, ZK Zihad's
 * original appstate/GraphQL/MQTT engine) is now the only
 * adapted engine; the bundled legacy fb-chat-api remains
 * available via ZK_FCA_ENGINE=legacy and as the load-failure
 * fallback. ZK_FCA_ENGINE=nx (or any unknown value) is
 * treated as zk with a log line. Login/auth failures never
 * fall through to another engine (extra login attempts
 * deepen checkpoints).
 *
 * This adapter preserves the exact api.* surface GoatBot
 * commands and bot/login/login.js already use:
 *   - login({ appState }, options, callback) — same signature;
 *     credential fallback stays in login.js (it produces an
 *     appstate, then this adapter logs in with it)
 *   - api.zkVerifyMessagingSession() — verifies via FCA ZK's
 *     own getSeqID + MQTT connect (healthy = /t_ms sync
 *     received), rejecting auth/checkpoint exactly like the
 *     legacy probe so login.js recovery wiring is unchanged.
 *     On success the probe listener is KEPT and adopted by
 *     the main listenMqtt call (probe handover — stop/start
 *     races poisoned the real listener in v2.3.6)
 *   - api.listenMqtt(callback) — FCA ZK control signals are
 *     mapped to the legacy shapes: ready ->
 *     { type: "zk_listen_healthy" }, account_inactive ->
 *     session-dead error (zkSessionDead + zkErrorClass),
 *     stop_listen -> stop_listen; raw start/stop operations
 *     are serialized through one queue with generation guards
 *     (exactly one raw listener at a time), and the watchdog
 *     treats a connected MQTT client as healthy instead of
 *     stop_listen-ing it
 *   - api.sendMessage(msg, threadID, callback, replyToMessage)
 *     — ZK effect names/ids map to numeric Messenger effect
 *     ids (love=1, gift=2, celebration=3, fire=4,
 *     magic/sparkles=5) sent natively by FCA ZK, with the
 *     legacy plain-send fallback on effect/sticker failure
 *     and attachment size pre-checks preserved.
 *   - api.sendTypingIndicator(threadID, callback) -> end(cb)
 *     — legacy contract
 *   - api.getAppState() normalised to the legacy key/value
 *     shape; api.httpPostFormData aliased to postFormData;
 *     api.stopListening/stopListeningAsync always present
 *
 * Engine selection: ZK_FCA_ENGINE=zk|legacy (default zk).
 * If FCA ZK fails to load on a host, the adapter logs a
 * sanitised summary and falls back to legacy instead of
 * crashing. Session recovery remains owned by
 * bot/login/zkRecovery.js (autoReconnect is forced off
 * unless ZK_FCA_AUTO_RECONNECT=1).
 *
 * SECURITY: appstate/cookie VALUES are never logged here —
 * only key names, counts, classes and sanitised messages.
 */

const { EventEmitter } = require("events");
const fs = require("fs");
const os = require("os");
const path = require("path");
const zkErrors = require("./src/zkErrors");
const zkForensics = require("./src/zkForensics");
const { getTextEffectId, resolveEffectInfo, getEffectInfo } = require("./src/zkTextEffects");
const { scrubString } = require("../logger/zkSanitize.js");
// v2.9.28 anti-suspension: one canonical desktop fingerprint +
// human-like send pacing at the single send choke point.
let zkFingerprint = null;
let zkSendPacing = null;
let zkAntiSuspend = null;
try { zkFingerprint = require("../bot/login/zkFingerprint.js"); } catch (_) { zkFingerprint = null; }
try { zkSendPacing = require("../bot/login/zkSendPacing.js"); } catch (_) { zkSendPacing = null; }
try { zkAntiSuspend = require("../bot/login/zkAntiSuspend.js"); } catch (_) { zkAntiSuspend = null; }
const ZK_CANONICAL_UA = zkFingerprint ? zkFingerprint.ZK_USER_AGENT
	: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

// Text effect ids (zkTextEffects): 1 love, 2 gift,
// 3 celebration, 4 fire, 5 sparkles/magic. FCA ZK sends
// these numeric ids natively; names resolve to ids here.
const EFFECT_ID_BY_NAME = {
	love: "1",
	hearts: "1",
	heart: "1",
	gift: "2",
	present: "2",
	box: "2",
	giftbox: "2",
	gift_wrap: "2",
	fire: "4",
	flame: "4",
	hot: "4",
	confetti: "3",
	party: "3",
	celebrate: "3",
	celebration: "3",
	halloween: "4",
	nom_nom_dash: "3",
	new_years: "3",
	valentines_day: "1",
	anti_valentines: "4",
	magic: "5",
	sparkles: "5",
	star: "5"
};

const LEGACY_EFFECT_KEYS = [
	"text_effect_ids", "textEffect", "text_effect", "text_effect_id",
	"textEffectId", "textEffectID", "effect_id", "effectID",
	"text_effect_name", "effectName", "effect_name"
];

function normalizeEngineName(value) {
	// v2.9.87: nx was removed. Default and every unknown or
	// nx-flavoured value resolve to zk (createEngineLogin
	// logs the removal when such a value was configured).
	if (value == null || String(value).trim() === "") return "zk";
	const v = String(value).trim().toLowerCase();
	if (["legacy", "old", "classic"].includes(v)) return "legacy";
	return "zk";
}

function isRemovedEngineName(value) {
	if (value == null || String(value).trim() === "") return false;
	const v = String(value).trim().toLowerCase();
	if (["zk", "fca-zk", "fcazk", "own", "custom"].includes(v)) return false;
	if (["legacy", "old", "classic"].includes(v)) return false;
	return true;
}

function resolveZkEffectId(msg) {
	if (!msg || typeof msg !== "object") return null;
	if (typeof msg.effect === "string") {
		const byName = EFFECT_ID_BY_NAME[msg.effect.trim().toLowerCase()];
		if (byName) return byName;
		const info = resolveEffectInfo(msg.effect.trim());
		if (info && EFFECT_ID_BY_NAME[info.name]) return EFFECT_ID_BY_NAME[info.name];
	}
	return getTextEffectId(msg);
}

function stripEffectFields(out) {
	const plain = { ...out };
	delete plain.effect;
	for (const key of LEGACY_EFFECT_KEYS) delete plain[key];
	return plain;
}

function normalizeAppState(appState) {
	if (typeof appState === "string") {
		return appState.split(";").map((pair) => {
			const eq = pair.indexOf("=");
			if (eq <= 0) return null;
			return {
				key: pair.slice(0, eq).trim(),
				value: pair.slice(eq + 1).trim(),
				domain: "facebook.com",
				path: "/"
			};
		}).filter((c) => c && c.key && c.value);
	}
	if (!Array.isArray(appState)) return appState;
	return appState
		.filter((c) => c && (c.key || c.name) && c.value != null && String(c.value) !== "")
		.map((c) => {
			const out = {
				key: String(c.key || c.name),
				value: String(c.value),
				domain: c.domain || "facebook.com",
				path: c.path || "/",
				hostOnly: Boolean(c.hostOnly)
			};
			if (c.creation) out.creation = c.creation;
			if (c.lastAccessed) out.lastAccessed = c.lastAccessed;
			if (c.expires) out.expires = c.expires;
			if (c.secure != null) out.secure = Boolean(c.secure);
			if (c.httpOnly != null) out.httpOnly = Boolean(c.httpOnly);
			return out;
		});
}

function normalizeGetAppState(raw) {
	if (!Array.isArray(raw)) return [];
	const byKey = new Map();
	for (const c of raw) {
		if (!c || !(c.key || c.name) || c.value == null || String(c.value) === "") continue;
		const item = {
			key: String(c.key || c.name),
			value: String(c.value),
			domain: c.domain || "facebook.com",
			path: c.path || "/",
			hostOnly: Boolean(c.hostOnly),
			creation: c.creation || new Date().toISOString(),
			lastAccessed: c.lastAccessed || new Date().toISOString()
		};
		if (c.expires) item.expires = c.expires instanceof Date ? c.expires.toISOString() : String(c.expires);
		if (c.secure != null) item.secure = Boolean(c.secure);
		if (c.httpOnly != null) item.httpOnly = Boolean(c.httpOnly);
		byKey.set(`${item.key}|${item.domain}|${item.path}`, item);
	}
	return [...byKey.values()];
}

function mapZkOptions(options, env = process.env) {
	const src = options && typeof options === "object" ? options : {};
	const out = {};
	for (const key of [
		"online", "selfListen", "selfListenEvent", "listenEvents", "listenTyping",
		"updatePresence", "forceLogin", "autoMarkDelivery", "autoMarkRead", "emitReady"
	]) {
		if (typeof src[key] === "boolean") out[key] = src[key];
	}
	// v2.9.28: one canonical desktop UA on every path —
	// engine flips must not change fingerprint.
	out.userAgent = ZK_CANONICAL_UA;
	if (typeof src.proxy === "string" && src.proxy) out.proxy = src.proxy;
	if (typeof src.logLevel === "string" && src.logLevel) out.logLevel = src.logLevel;
	if (src.pageID != null && String(src.pageID) !== "") out.pageID = String(src.pageID);
	// ZK recovery owns re-login backoff on every engine.
	out.autoReconnect = env && env.ZK_FCA_AUTO_RECONNECT === "1" ? Boolean(src.autoReconnect) : false;
	out.emitReady = true;
	return out;
}

function sessionDeadError(reason, detail) {
	let cls;
	if (reason === "verification_required" || reason === "login_blocked") cls = "checkpoint";
	else if (reason === "not_logged_in" || reason === "auth_error") cls = "auth";
	else cls = zkErrors.classifyError({ error: detail || reason || "" }).class;
	if (cls !== "auth" && cls !== "checkpoint") cls = "auth";
	return {
		type: "account_inactive",
		error: cls === "checkpoint" ? "Checkpoint / verification required" : "Not logged in",
		zkErrorClass: cls,
		zkSessionDead: true,
		zkReason: reason || null
	};
}

function classifyEngineLoginError(err) {
	const classified = zkErrors.classifyError(err);
	const summary = zkForensics.summarizeError(err);
	const safe = new Error(classified.message || "Facebook login failed");
	safe.name = classified.class === "checkpoint" ? "CHECKPOINT"
		: classified.class === "auth" ? "NOT_LOGGED_IN"
			: (summary.errorName || "Error");
	safe.error = classified.message;
	safe.zkErrorClass = classified.class;
	safe.zkSessionDead = classified.class === "auth" || classified.class === "checkpoint";
	safe.code = classified.code;
	safe.zkErrorName = summary.errorName;
	safe.zkErrorMessage = summary.errorMessage;
	return safe;
}

/**
 * Map one FCA ZK listen callback invocation to the legacy shapes
 * bot/login/login.js consumes. Returns { kind, error, event } with
 * kind: healthy | session-dead | stop | error | event.
 */
function mapListenSignal(err, event, engine = "zk") {
	if ((err && err.type === "ready") || (event && event.type === "ready"))
		return { kind: "healthy", error: null, event: { type: "zk_listen_healthy", engine } };
	if (err && err.type === "account_inactive")
		return { kind: "session-dead", error: sessionDeadError(err.reason, err.error), event: null };
	if (event && event.type === "account_inactive")
		return { kind: "session-dead", error: sessionDeadError(event.reason, event.error), event: null };
	if (err && err.type === "stop_listen") {
		const classified = zkErrors.classifyError(err);
		if (classified.class === "auth" || classified.class === "checkpoint")
			return { kind: "session-dead", error: sessionDeadError(null, err.error), event: null };
		return {
			kind: "stop",
			error: {
				type: "stop_listen",
				error: scrubString(String(err.error || "Connection refused: Server unavailable")).slice(0, 160),
				zkErrorClass: classified.class
			},
			event: null
		};
	}
	if (err) {
		const classified = zkErrors.classifyError(err);
		if (classified.class === "auth" || classified.class === "checkpoint")
			return { kind: "session-dead", error: sessionDeadError(err.reason || err.zkReason, err.error || err.message), event: null };
		return {
			kind: "error",
			error: { error: classified.message, zkErrorClass: classified.class, code: classified.code },
			event: null
		};
	}
	return { kind: "event", error: null, event };
}

function fallbackHelps(classified) {
	return classified.class !== "auth"
		&& classified.class !== "checkpoint"
		&& classified.class !== "rate-limit";
}

function adaptApi(api, deps = {}, engine = "zk") {
	// v2.9.87: FCA ZK is the only adapted engine.
	const engineName = "zk";
	const env = deps.env || process.env;
	const log = deps.log || require("npmlog");
	const verifyTimeoutMs = deps.verifyTimeoutMs || 60000;
	const listenWatchdogMs = deps.listenWatchdogMs || 90000;

	const rawListen = typeof api.listenMqtt === "function" ? api.listenMqtt : null;
	const rawSend = typeof api.sendMessage === "function" ? api.sendMessage : null;
	const rawGetAppState = typeof api.getAppState === "function" ? api.getAppState : null;
	const rawSetOptions = typeof api.setOptions === "function" ? api.setOptions : null;
	const rawTyping = typeof api.sendTypingIndicator === "function" ? api.sendTypingIndicator : null;
	const rawGetCurrentUserID = typeof api.getCurrentUserID === "function" ? api.getCurrentUserID : null;

	// v2.9.28 send pacing: created lazily on first send so the
	// bot config (antiSuspend.sendPacing) is loaded by then.
	// deps.sendPacer injects a pacer for tests.
	let sendPacer = deps.sendPacer || null;
	function getSendPacer() {
		if (sendPacer) return sendPacer;
		if (!zkSendPacing) return null;
		try {
			sendPacer = zkSendPacing.createSendPacer({ config: global.GoatBot && global.GoatBot.config });
		} catch (_) {
			sendPacer = null;
		}
		return sendPacer;
	}
	api.__zkSendPacer = getSendPacer;

	// v2.9.90 typing throttle: at most one typing-on signal per
	// thread per 5s — typing is a Facebook-visible signal, and
	// burst typing reads as automation. deps.typingThrottler
	// injects one for tests. Typing-off is never throttled.
	let typingThrottler = deps.typingThrottler || null;
	function getTypingThrottler() {
		if (typingThrottler) return typingThrottler;
		if (!zkSendPacing || typeof zkSendPacing.createTypingThrottler !== "function") return null;
		try {
			typingThrottler = zkSendPacing.createTypingThrottler({});
		} catch (_) {
			typingThrottler = null;
		}
		return typingThrottler;
	}
	function typingAllowed(threadID) {
		try {
			const throttler = getTypingThrottler();
			return !throttler || throttler.tryAcquire(threadID);
		} catch (_) {
			return true; // throttling must never break typing callers
		}
	}
	api.__zkTypingThrottler = getTypingThrottler;

	const state = {
		activeCallback: null,
		activeEmitter: null,
		rawEmitter: null,
		rawStop: null,
		healthy: false,
		deadNotified: false,
		stopped: true,
		watchdog: null,
		// v2.3.6: listen/stop lifecycle serialization. The raw
		// engine ends its MQTT client asynchronously, and a
		// listen started before that finishes can stay dead
		// (autoReconnect is off, so nothing retries). All raw
		// start/stop operations therefore run through one
		// promise queue, each listen gets a generation, and a
		// stop only resolves once the raw end callback fired.
		gen: 0,
		rawGen: 0,
		queue: Promise.resolve(),
		stopPromise: null,
		probeHeld: false,
		pendingEvents: []
	};

	api.zkEngine = engineName;

	if (!api.httpPostFormData && typeof api.postFormData === "function")
		api.httpPostFormData = api.postFormData;

	api.getCurrentUserID = function () {
		if (rawGetCurrentUserID) {
			const id = rawGetCurrentUserID.call(api);
			if (id != null && String(id) !== "") return String(id);
		}
		const appState = normalizeGetAppState(rawGetAppState ? rawGetAppState.call(api) : []);
		const c = appState.find((x) => x.key === "c_user" || x.key === "i_user");
		return c ? String(c.value) : "";
	};

	api.getAppState = function () {
		return normalizeGetAppState(rawGetAppState ? rawGetAppState.call(api) : []);
	};

	api.setOptions = function (options) {
		if (rawSetOptions) rawSetOptions(mapZkOptions(options, env));
	};

	api.sendTypingIndicator = function (threadID, callback) {
		let called = false;
		const done = (err) => {
			if (called) return;
			called = true;
			try { if (typeof callback === "function") callback(err || null); } catch (_) { /* typing must not crash commands */ }
		};
		if (!rawTyping || !threadID) {
			done(null);
			return function end(cb) { if (typeof cb === "function") cb(null); };
		}
		// v2.9.90: typing-on throttled to one per thread per 5s;
		// a throttled call resolves as success without signalling.
		if (!typingAllowed(threadID)) {
			done(null);
			return function end(cb) { if (typeof cb === "function") cb(null); };
		}
		try {
			const p = rawTyping.call(api, threadID, true, { duration: 3000, autoStop: false }, (err) => done(err));
			if (p && typeof p.catch === "function") p.catch((err) => done(err));
		} catch (err) {
			done(err);
		}
		return function end(cb) {
			try {
				const p2 = rawTyping.call(api, threadID, false, {}, () => {});
				if (p2 && typeof p2.catch === "function") p2.catch(() => {});
			} catch (_) { /* best effort */ }
			if (typeof cb === "function") cb(null);
		};
	};

	function normalizeOutgoing(msg) {
		const source = typeof msg === "string" ? { body: msg } : (msg && typeof msg === "object" ? msg : { body: msg });
		// FCA ZK speaks numeric Messenger effect ids natively,
		// including magic/sparkles (5).
		const effectInfo = getEffectInfo(source);
		const effectId = resolveZkEffectId(source);
		const out = stripEffectFields(source);
		if (effectId) {
			out.text_effect_id = effectId;
			out.text_effect_ids = [effectId];
		}
		return {
			out,
			effectName: effectInfo ? effectInfo.name : effectId ? `zk-effect-${effectId}` : null,
			effectId,
			requestedEffect: effectInfo ? effectInfo.name : null,
			wireId: effectId || null,
			wire: null
		};
	}

	// v2.3.7 send reliability: an MQTT send can wait ~18s for
	// an ack before falling back to the HTTP OldMessage path
	// — live _effect replies took ~45s through that chain. The adapter now: (1) sends straight
	// over HTTP when the MQTT client is known-disconnected, (2)
	// makes ONE immediate HTTP attempt on ack-timeout/network
	// failure instead of re-entering the MQTT chain for fallbacks,
	// and (3) logs the final per-send result (via + ms + class).
	function isAckTimeout(err) {
		const text = String((err && (err.error || err.message)) || err || "");
		return /timeout waiting for ack|mqtt sendmessage timed out|ack timeout|mqtt response timeout/i.test(text);
	}

	function mqttKnownDisconnected() {
		try {
			return typeof api.isMqttConnected === "function" && api.isMqttConnected() !== true;
		} catch (_) {
			return false;
		}
	}

	function httpAvailable() {
		return typeof api.OldMessage === "function";
	}

	function httpSend(out, threadID, replyToMessage, isSingleUser) {
		return new Promise((resolve, reject) => {
			try {
				api.OldMessage(out, threadID, (err, data) => {
					if (err) reject(err);
					else resolve(data);
				}, replyToMessage, isSingleUser);
			} catch (err) {
				reject(err);
			}
		});
	}

	// v3.2.2: per-send timing breakdown rides on effectMeta
	// (per-send object): queueMs = pacing wait before the
	// send started, ackMs = wire time after it.
	function logSendResult(via, startedAt, effectName, cls, effectMeta) {
		// v2.9.2: always log the requested effect and the exact
		// numeric wire id sent, so a non-animating effect is
		// diagnosable from logs alone (avatar ids 1000-1003 were
		// invisible in logs when they silently failed live).
		const requested = effectMeta && effectMeta.requestedEffect ? effectMeta.requestedEffect : null;
		const wireId = effectMeta && effectMeta.wireId != null ? effectMeta.wireId : null;
		const wire = effectMeta && effectMeta.wire ? effectMeta.wire : null;
		const degraded = requested && effectName && requested.toLowerCase() !== String(effectName).toLowerCase();
		const totalMs = Date.now() - startedAt;
		const queueMs = effectMeta && Number.isFinite(effectMeta.queueMs) ? effectMeta.queueMs : 0;
		const ackMs = effectMeta && effectMeta.attemptStartAt ? Math.max(0, Date.now() - effectMeta.attemptStartAt) : totalMs;
		log.info("sendMessage", `[ZK Send] via=${via} ms=${totalMs} queueMs=${queueMs} ackMs=${ackMs} effect=${effectName || "none"}${wire ? ` wire=${wire}` : ""}${wireId != null ? ` wireId=${wireId}` : ""}${degraded ? ` requested=${requested}` : ""}${cls ? ` class=${cls}` : ""} (ZK Bot)`);
	}

	function finishResult(result, threadID) {
		if (result && typeof result === "object" && !result.threadID && threadID != null)
			result.threadID = String(threadID);
		return result;
	}

	// Attachments pass straight to FCA ZK's sender, which
	// downloads URL strings / writes Buffers / reads local
	// paths itself (fca-zk/send.js attachmentToFile). The
	// adapter-level temp-stream resolution that the removed
	// nx engine needed (it silently dropped URL strings) was
	// deleted in v2.9.87.

	async function doSend(msg, threadID, replyToMessage, isSingleUser) {
		const startedAt = Date.now();
		if (!rawSend && !httpAvailable()) {
			const err = new Error(`${engineName} sendMessage is unavailable`);
			err.zkErrorClass = "unknown";
			throw err;
		}
		const { out, effectName, requestedEffect, wireId, wire } = normalizeOutgoing(msg);
		const effectMeta = { requestedEffect, wireId, wire };
		// v2.9.93: attachment detection runs BEFORE any send
		// attempt and is logged, so a media send can never
		// silently bypass the Mercury-first + verify path
		// (live 2026-12-20 21:53: _music failed with zero
		// "[ZK Send] attach" lines). Detection covers every
		// shape call sites use: a single stream (music
		// Transform, fs.ReadStream), an array of streams
		// (sendWithAttachments, thumbnails), a URL/path
		// string (music-engine fallback), a Buffer, and
		// {buffer|data|path|url} objects — under either the
		// `attachment` or `attachments` key.
		const attachInfo = detectAttachments(out);
		if (attachInfo) {
			out.attachment = attachInfo.list.length === 1 && !attachInfo.wasArray ? attachInfo.list[0] : attachInfo.list;
			delete out.attachments;
			const validation = zkErrors.validateAttachments(attachInfo.list);
			if (!validation.ok) {
				const err = new Error(validation.error);
				err.zkErrorClass = "validation";
				throw err;
			}
			logAttachDetect(attachInfo);
		}
		const attemptOut = () => out;
		// v2.9.28 anti-suspension send pacing: shape bursts
		// (≥1200ms between sends per thread, ≤12 sends/minute
		// globally since v2.9.90, queueing) while a lone reply still goes
		// immediately. For slow commands, show the typing
		// indicator first so the wait reads as a human
		// composing, not a bot bursting. Typing is best-effort
		// and never blocks or breaks the send.
		try {
			const commandName = zkAntiSuspend && typeof zkAntiSuspend.currentCommand === "function"
				? zkAntiSuspend.currentCommand()
				: null;
			if (commandName && zkAntiSuspend.isSlowCommand(commandName) && rawTyping && threadID && typingAllowed(threadID)) {
				const p = rawTyping.call(api, threadID, true, { duration: 3000, autoStop: false }, () => {});
				if (p && typeof p.catch === "function") p.catch(() => {});
			}
		} catch (_) { /* typing must never break a send */ }
		try {
			const pacer = getSendPacer();
			if (pacer) await pacer.acquire(threadID);
		} catch (_) { /* pacing must never break a send */ }
		// v3.2.2: pacing wait vs wire time, for the [ZK Send]
		// breakdown. The send STARTS here — a slow ack on a
		// previous send never delays this start (pacing gates
		// starts only; acks run in parallel).
		effectMeta.queueMs = Date.now() - startedAt;
		effectMeta.attemptStartAt = Date.now();
		return await doSendAttempts(attemptOut, out, effectName, startedAt, threadID, replyToMessage, isSingleUser, effectMeta, attachInfo);
	}

	async function doSendAttempts(attemptOut, out, effectName, startedAt, threadID, replyToMessage, isSingleUser, effectMeta, attachInfo) {
		// MQTT known-disconnected: the publish could only queue and
		// time out — go straight to HTTP (effects are MQTT-only,
		// so the HTTP send is plain; the user still gets a reply).
		if (mqttKnownDisconnected() && httpAvailable()) {
			const plain = stripEffectFields(attemptOut());
			try {
				const result = await httpSend(plain, threadID, replyToMessage, isSingleUser);
				logSendResult("http", startedAt, effectName, "mqtt-disconnected", effectMeta);
				// v2.9.92: attachment sends must verify as
				// delivered before counting as success.
				const verified = await finishAttachmentSend(result, out, threadID, startedAt, () =>
					rawSend.call(api, attemptOut(), threadID, null, replyToMessage, isSingleUser)
				);
				return finishResult(verified, threadID);
			} catch (httpErr) {
				const classified = zkErrors.classifyError(httpErr);
				if (attachInfo) logAttachFinal(attachInfo.kind, "mercury", false, "fail", startedAt);
				logSendResult("failed", startedAt, effectName, classified.class, effectMeta);
				throw httpErr;
			}
		}
		try {
			const result = await rawSend.call(api, attemptOut(), threadID, null, replyToMessage, isSingleUser);
			logSendResult("mqtt", startedAt, effectName, null, effectMeta);
			// v2.9.92: attachment sends must verify as
			// delivered; a confirmed-missing verdict retries
			// once via the alternate route (Mercury <-> LS).
			const verified = await finishAttachmentSend(result, out, threadID, startedAt, () => {
				if ((result && result.route) === "mercury") {
					return rawSend.call(api, { ...attemptOut(), zkAttachRoute: "ls" }, threadID, null, replyToMessage, isSingleUser);
				}
				return httpSend(stripEffectFields(attemptOut()), threadID, replyToMessage, isSingleUser);
			});
			return finishResult(verified, threadID);
		} catch (err) {
			// v2.9.92: an unverified attachment already spent
			// its one alternate-route retry inside
			// finishAttachmentSend — never re-enter the
			// fallback chain (that would send a third copy).
			if (err && err.code === "ZK_ATTACH_UNVERIFIED") {
				logSendResult("failed", startedAt, effectName, "network", effectMeta);
				throw err;
			}
			const classified = zkErrors.classifyError(err);
			if (err && typeof err === "object" && !err.zkErrorClass) {
				try { err.zkErrorClass = classified.class; } catch (_) { /* frozen error */ }
			}
			if (classified.class === "auth" || classified.class === "checkpoint")
				zkErrors.setSessionState("dead", classified.class);
			// v2.9.93: attachment sends that THROW never reached
			// finishAttachmentSend in v2.9.92 (it only ran on
			// success), so an "unknown" upload/send failure
			// skipped the alternate route + verify entirely —
			// and utils.message.reply swallowed the throw into
			// a fake success (✅ with no audio, live 21:53).
			// An attachment failure now: (1) checks history —
			// the send may have landed despite the throw (lost
			// ack); (2) else tries ONE alternate-route send
			// (Mercury HTTP, else LS-forced raw) and verifies
			// it; (3) still unproven -> ZK_ATTACH_UNVERIFIED
			// so callers react ❌. Auth/checkpoint/rate-limit
			// hard-stop (fallbackHelps excludes them).
			if (attachInfo && fallbackHelps(classified)) {
				const landed = await findLandedAttachment(threadID, startedAt);
				if (landed) {
					logAttachFinal(attachInfo.kind, "mqtt", true, "ok", startedAt);
					logSendResult("mqtt", startedAt, effectName, classified.class, effectMeta);
					return finishResult({ ...landed, verified: true, verifyVerdict: "ok" }, threadID);
				}
				try {
					const altResult = httpAvailable()
						? await httpSend(stripEffectFields(attemptOut()), threadID, replyToMessage, isSingleUser)
						: await rawSend.call(api, { ...attemptOut(), zkAttachRoute: "ls" }, threadID, null, replyToMessage, isSingleUser);
					logSendResult(httpAvailable() ? "http" : "mqtt", startedAt, effectName, classified.class, effectMeta);
					const verified = await finishAttachmentSend(altResult, out, threadID, startedAt, () =>
						rawSend.call(api, { ...attemptOut(), zkAttachRoute: "ls" }, threadID, null, replyToMessage, isSingleUser)
					);
					return finishResult(verified, threadID);
				} catch (altErr) {
					if (altErr && altErr.code === "ZK_ATTACH_UNVERIFIED") {
						logSendResult("failed", startedAt, effectName, "network", effectMeta);
						throw altErr;
					}
					logAttachFinal(attachInfo.kind, "mercury", false, "fail", startedAt);
					logSendResult("failed", startedAt, effectName, zkErrors.classifyError(altErr).class, effectMeta);
					const unverified = new Error("Attachment send could not be verified as delivered");
					unverified.zkErrorClass = "network";
					unverified.code = "ZK_ATTACH_UNVERIFIED";
					unverified.cause = altErr;
					throw unverified;
				}
			}
			if (attachInfo) {
				// Hard-stop classes never retry — but the
				// failure still logs as an attachment failure.
				logAttachFinal(attachInfo.kind, "mqtt", false, "fail", startedAt);
			}
			// One immediate HTTP attempt on ack timeout / network
			// failure — never a second trip through the MQTT chain.
			if ((isAckTimeout(err) || classified.class === "network") && fallbackHelps(classified) && httpAvailable()) {
				log.warn("sendMessage", `MQTT send failed [${classified.class}] — one HTTP fallback attempt (ZK Bot)`);
				const plain = stripEffectFields(attemptOut());
				try {
					const result = await httpSend(plain, threadID, replyToMessage, isSingleUser);
					logSendResult("http", startedAt, effectName, classified.class, effectMeta);
					const verified = await finishAttachmentSend(result, out, threadID, startedAt, () =>
						rawSend.call(api, { ...attemptOut(), zkAttachRoute: "ls" }, threadID, null, replyToMessage, isSingleUser)
					);
					return finishResult(verified, threadID);
				} catch (httpErr) {
					const httpClassified = zkErrors.classifyError(httpErr);
					logSendResult("failed", startedAt, effectName, httpClassified.class, effectMeta);
					throw httpErr;
				}
			}
			if (effectName && fallbackHelps(classified)) {
				log.warn("sendMessage", `Effect send failed [${classified.class}] — falling back to plain send (ZK Bot)`);
				const plain = stripEffectFields(attemptOut());
				try {
					const result = httpAvailable()
						? await httpSend(plain, threadID, replyToMessage, isSingleUser)
						: await rawSend.call(api, plain, threadID, null, replyToMessage, isSingleUser);
					logSendResult(httpAvailable() ? "http" : "mqtt", startedAt, effectName, classified.class, effectMeta);
					// v2.9.93: an effect+attachment fallback is
					// still an attachment send — verify it.
					const verified = await finishAttachmentSend(result, out, threadID, startedAt, () =>
						rawSend.call(api, { ...attemptOut(), zkAttachRoute: "ls" }, threadID, null, replyToMessage, isSingleUser)
					);
					return finishResult(verified, threadID);
				} catch (plainErr) {
					logSendResult("failed", startedAt, effectName, zkErrors.classifyError(plainErr).class, effectMeta);
					throw plainErr;
				}
			}
			if (out.sticker && out.body && fallbackHelps(classified)) {
				log.warn("sendMessage", `Sticker send failed [${classified.class}] — falling back to plain body (ZK Bot)`);
				const plain = stripEffectFields(attemptOut());
				delete plain.sticker;
				try {
					const result = httpAvailable()
						? await httpSend(plain, threadID, replyToMessage, isSingleUser)
						: await rawSend.call(api, plain, threadID, null, replyToMessage, isSingleUser);
					logSendResult(httpAvailable() ? "http" : "mqtt", startedAt, effectName, classified.class, effectMeta);
					const verified = await finishAttachmentSend(result, out, threadID, startedAt, () =>
						rawSend.call(api, { ...attemptOut(), zkAttachRoute: "ls" }, threadID, null, replyToMessage, isSingleUser)
					);
					return finishResult(verified, threadID);
				} catch (plainErr) {
					logSendResult("failed", startedAt, effectName, zkErrors.classifyError(plainErr).class, effectMeta);
					throw plainErr;
				}
			}
			logSendResult("failed", startedAt, effectName, classified.class, effectMeta);
			throw err;
		}
	}

	// Direct HTTP send (FCA ZK OldMessage, /messaging/send/) for
	// callers that already know MQTT failed — e.g. zkFca's effect
	// fallback — so they don't re-enter the 18s+25s MQTT ack chain.
	api.zkSendHttp = async function (msg, threadID, replyToMessage, isSingleUser) {
		const startedAt = Date.now();
		const { out, effectName, requestedEffect, wireId, wire } = normalizeOutgoing(msg);
		const effectMeta = { requestedEffect, wireId, wire };
		// v2.9.93: the direct-HTTP path detects + verifies
		// attachments exactly like doSend — no bypass.
		const attachInfo = detectAttachments(out);
		if (attachInfo) {
			out.attachment = attachInfo.list.length === 1 && !attachInfo.wasArray ? attachInfo.list[0] : attachInfo.list;
			delete out.attachments;
			const validation = zkErrors.validateAttachments(attachInfo.list);
			if (!validation.ok) {
				const err = new Error(validation.error);
				err.zkErrorClass = "validation";
				throw err;
			}
			logAttachDetect(attachInfo);
		}
		if (!httpAvailable()) {
			const err = new Error("HTTP send (OldMessage) is unavailable");
			err.zkErrorClass = "unknown";
			throw err;
		}
		const plain = stripEffectFields(out);
		try {
			const result = await httpSend(plain, threadID, replyToMessage, isSingleUser);
			logSendResult("http", startedAt, effectName, null, effectMeta);
			const verified = await finishAttachmentSend(result, out, threadID, startedAt, () =>
				rawSend.call(api, { ...plain, zkAttachRoute: "ls" }, threadID, null, replyToMessage, isSingleUser)
			);
			return finishResult(verified, threadID);
		} catch (err) {
			if (attachInfo && !(err && err.code === "ZK_ATTACH_UNVERIFIED"))
				logAttachFinal(attachInfo.kind, "mercury", false, "fail", startedAt);
			logSendResult("failed", startedAt, effectName, zkErrors.classifyError(err).class, effectMeta);
			throw err;
		}
	};

	// v2.3.8: thread-folder APIs for the pending command.
	// getThreadList + handleMessageRequest error shapes are
	// raw; wrap both so callers always get a classified
	// error (zkErrorClass) and either a callback or a promise,
	// matching the legacy surface. Session-dead classes also mark
	// the session state, like sendMessage does.
	const rawGetThreadList = typeof api.getThreadList === "function" ? api.getThreadList : null;
	const rawHandleMessageRequest = typeof api.handleMessageRequest === "function" ? api.handleMessageRequest : null;

	function wrapThreadCall(rawFn, name, args, callback) {
		const promise = new Promise((resolve, reject) => {
			if (!rawFn) {
				const err = new Error(`${name} is unavailable on this engine`);
				err.zkErrorClass = "unknown";
				reject(err);
				return;
			}
			let settled = false;
			const done = (err, data) => {
				if (settled) return;
				settled = true;
				if (err) {
					const classified = zkErrors.classifyError(err);
					if (err && typeof err === "object" && !err.zkErrorClass) {
						try { err.zkErrorClass = classified.class; } catch (_) { /* frozen error */ }
					}
					if (classified.class === "auth" || classified.class === "checkpoint")
						zkErrors.setSessionState("dead", classified.class);
					reject(err);
				} else {
					resolve(data);
				}
			};
			try {
				const result = rawFn.call(api, ...args, done);
				if (result && typeof result.then === "function")
					result.then((data) => done(null, data), (err) => done(err));
			} catch (err) {
				done(err);
			}
		});
		if (typeof callback === "function")
			promise.then((v) => callback(null, v), (e) => callback(e));
		return promise;
	}

	api.getThreadList = function (limit, timestamp, tags, callback) {
		if (typeof tags === "function") {
			callback = tags;
			tags = [""];
		}
		return wrapThreadCall(rawGetThreadList, "getThreadList", [limit, timestamp == null ? null : timestamp, tags], callback);
	};

	api.handleMessageRequest = function (threadID, accept, callback) {
		return wrapThreadCall(rawHandleMessageRequest, "handleMessageRequest", [threadID, Boolean(accept)], callback);
	};

	// v2.8.0 music: FCA ZK ships searchMusic/getMusicPreview.
	// The adapter supplies the same surface so _music works
	// on every engine. v3.1.1: the shared ZK music core
	// (fb-chat-api/fca-zk/music.js) is iTunes-direct search
	// + a trackId preview byte cache — the native sticker
	// chase (FB picker / IG / EAAD / XMA) was dropped at
	// ZK Zihad's order; _music is fast audio-only.
	const rawSearchMusic = typeof api.searchMusic === "function" ? api.searchMusic : null;
	const rawGetMusicPreview = typeof api.getMusicPreview === "function" ? api.getMusicPreview : null;
	const rawGetThreadHistory = typeof api.getThreadHistory === "function" ? api.getThreadHistory : null;

	// v2.9.30: fetch-back verifier for music sends. An acked
	// send rendered nothing live (2026-12-19), so the music
	// core now confirms our message exists in the thread
	// with a renderable attachment before claiming success.
	// Resolves true/false, or null when history is
	// unavailable (missing API or fetch error) — never
	// throws into the send path.
	async function verifyMusicSent(threadID, messageID) {
		if (!rawGetThreadHistory || !messageID) return null;
		let history;
		try {
			history = await rawGetThreadHistory.call(api, String(threadID), 15, null);
		} catch (_) {
			return null;
		}
		if (!Array.isArray(history)) return null;
		const mine = history.find((m) => m && String(m.messageID) === String(messageID));
		if (!mine) return false;
		const attachments = Array.isArray(mine.attachments) ? mine.attachments : [];
		return attachments.length > 0;
	}
	api.zkVerifySent = verifyMusicSent;

	// v2.9.92: attachment delivery verification. Live
	// 2026-12-20: _music sends acked at upload time while
	// nothing landed in the thread, and the command still
	// reacted ✅. An attachment send now counts as success
	// only when a fetch-back finds our message with an
	// attachment in the thread history. A confirmed-missing
	// verdict retries once via the alternate route; still
	// missing throws ZK_ATTACH_UNVERIFIED so callers react
	// ❌ (media rule: no error text). History being
	// unavailable is "skip" — never fail a send on verify
	// infrastructure.
	// v2.9.93: one attachment detector for every send path.
	// Shapes in use across the bot (grep 2026-12-20):
	//  - stream: music's fetchStream Transform (filename +
	//    contentType props), fs.createReadStream (autolink,
	//    tiktok, sing/video via zkMedia, avatar, gpt),
	//    zkMedia resolved.stream, collage streams;
	//  - array: sendWithAttachments multi-file, ytb
	//    thumbnails, emojimix/appstore/rank image lists,
	//    callad/notification getStreamsFromAttachment;
	//  - url: music-engine fallback preview URL string,
	//    {url} objects from store-installed commands;
	//  - buffer: avatar-effect WebP Buffer, {buffer|data};
	//  - path: {path, filename} objects, local path strings.
	// The `attachments` (plural) key is folded in too, so
	// no key spelling can bypass Mercury-first + verify.
	function attachmentShapeOf(att) {
		if (Buffer.isBuffer(att) || att instanceof Uint8Array) return "buffer";
		if (typeof att === "string") return /^https?:\/\//i.test(att) ? "url" : "path";
		if (!att || typeof att !== "object") return "object";
		if (typeof att.pipe === "function" || typeof att.on === "function" || typeof att[Symbol.asyncIterator] === "function") return "stream";
		if (Buffer.isBuffer(att.buffer) || Buffer.isBuffer(att.data) || typeof att.arrayBuffer === "function") return "buffer";
		if (typeof att.url === "string" && /^https?:\/\//i.test(att.url)) return "url";
		if (typeof att.path === "string" && att.path) return "path";
		return "object";
	}

	function attachKindLabel(att) {
		let kind = "file";
		try {
			kind = zkErrors.detectAttachmentKind(att) || "file";
		} catch (_) { /* keep file */ }
		if (kind === "image") return "photo";
		return kind === "audio" || kind === "video" ? kind : "file";
	}

	function detectAttachments(out) {
		if (!out || typeof out !== "object") return null;
		const raw = out.attachment != null ? out.attachment : out.attachments;
		if (raw == null) return null;
		const wasArray = Array.isArray(raw);
		const list = (wasArray ? raw : [raw]).filter((a) => a != null && a !== "");
		if (!list.length) return null;
		return {
			list,
			wasArray,
			kind: attachKindLabel(list[0]),
			shape: wasArray ? "array" : attachmentShapeOf(list[0])
		};
	}

	api.__zkDetectAttachments = detectAttachments;

	function logAttachDetect(attachInfo) {
		try {
			log.info("sendMessage", `[ZK Send] attach-detect kind=${attachInfo.kind} shape=${attachInfo.shape} count=${attachInfo.list.length} (ZK Bot)`);
		} catch (_) { /* logging must never break a send */ }
	}

	function attachKindOf(out) {
		const info = detectAttachments(out);
		return info ? info.kind : null;
	}

	function logAttachFinal(kind, route, ok, verify, startedAt) {
		try {
			log.info("sendMessage", `[ZK Send] attach kind=${kind} route=${route} ok=${ok ? "yes" : "no"} verify=${verify} ms=${Date.now() - startedAt} (ZK Bot)`);
		} catch (_) { /* logging must never break a send */ }
	}

	async function fetchHistoryForVerify(threadID) {
		if (!rawGetThreadHistory) return null;
		try {
			const history = await rawGetThreadHistory.call(api, String(threadID), 15, null);
			return Array.isArray(history) ? history : null;
		} catch (_) {
			return null;
		}
	}

	function historyHasAttachment(history, messageID, sinceMs) {
		if (!Array.isArray(history)) return false;
		if (messageID) {
			const mine = history.find((m) => m && String(m.messageID) === String(messageID));
			if (mine) return (Array.isArray(mine.attachments) ? mine.attachments : []).length > 0;
		}
		// LS/HTTP fallbacks can return an otid instead of the
		// real mid — scan for our own recent attachment
		// message instead of trusting the returned id.
		const botID = typeof api.getCurrentUserID === "function" ? String(api.getCurrentUserID() || "") : "";
		const floor = (Number(sinceMs) || 0) - 5000;
		return history.some((m) => {
			if (!m || !m.messageID) return false;
			if (botID && String(m.senderID || "") !== botID) return false;
			const ts = Number(m.timestamp);
			if (Number.isFinite(ts) && ts > 0 && ts < floor) return false;
			return (Array.isArray(m.attachments) ? m.attachments : []).length > 0;
		});
	}

	// v2.9.93: after a THROWN attachment send, the message
	// may still have landed (lost ack). Scan history for
	// our own recent attachment message before sending a
	// second copy. Resolves { messageID, threadID } or
	// null; never throws.
	async function findLandedAttachment(threadID, sinceMs) {
		const history = await fetchHistoryForVerify(threadID);
		if (!history) return null;
		const botID = typeof api.getCurrentUserID === "function" ? String(api.getCurrentUserID() || "") : "";
		const floor = (Number(sinceMs) || 0) - 5000;
		for (const m of history) {
			if (!m || !m.messageID) continue;
			if (botID && String(m.senderID || "") !== botID) continue;
			const ts = Number(m.timestamp);
			if (Number.isFinite(ts) && ts > 0 && ts < floor) continue;
			if ((Array.isArray(m.attachments) ? m.attachments : []).length > 0)
				return { messageID: String(m.messageID), threadID: String(threadID), timestamp: ts || Date.now(), route: "mqtt" };
		}
		return null;
	}

	async function verifyAttachmentDelivery(result, threadID, sinceMs) {
		if (!rawGetThreadHistory) return "skip";
		const delay1 = deps.attachVerifyDelayMs != null ? deps.attachVerifyDelayMs : 1000;
		const delay2 = deps.attachVerifyRetryDelayMs != null ? deps.attachVerifyRetryDelayMs : 2000;
		const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
		if (delay1 > 0) await sleep(delay1);
		let history = await fetchHistoryForVerify(threadID);
		if (!history) return "skip";
		if (historyHasAttachment(history, result && result.messageID, sinceMs)) return "ok";
		if (delay2 > 0) await sleep(delay2);
		history = await fetchHistoryForVerify(threadID);
		if (!history) return "skip";
		return historyHasAttachment(history, result && result.messageID, sinceMs) ? "ok" : "fail";
	}

	async function finishAttachmentSend(result, out, threadID, startedAt, retryFn) {
		const kind = attachKindOf(out);
		if (!kind) return result;
		const route = (result && result.route) || "mqtt";
		const verdict = await verifyAttachmentDelivery(result, threadID, startedAt);
		logAttachFinal(kind, route, true, verdict, startedAt);
		if (verdict !== "fail") {
			if (result && typeof result === "object") {
				result.verified = verdict === "ok";
				// v2.9.93: callers (music) must distinguish a
				// proven delivery ("ok") from an unavailable
				// history ("skip") — both may ✅, but only
				// "ok" is proof.
				result.verifyVerdict = verdict;
			}
			return result;
		}
		let retryResult;
		try {
			retryResult = await retryFn();
		} catch (retryErr) {
			logAttachFinal(kind, route, false, "fail", startedAt);
			const err = new Error("Attachment send could not be verified as delivered");
			err.zkErrorClass = "network";
			err.code = "ZK_ATTACH_UNVERIFIED";
			err.cause = retryErr;
			throw err;
		}
		const retryRoute = (retryResult && retryResult.route) || "mercury";
		const verdict2 = await verifyAttachmentDelivery(retryResult, threadID, startedAt);
		logAttachFinal(kind, retryRoute, verdict2 !== "fail", verdict2, startedAt);
		if (verdict2 === "fail") {
			const err = new Error("Attachment send could not be verified as delivered");
			err.zkErrorClass = "network";
			err.code = "ZK_ATTACH_UNVERIFIED";
			throw err;
		}
		if (retryResult && typeof retryResult === "object") {
			retryResult.verified = verdict2 === "ok";
			retryResult.verifyVerdict = verdict2;
		}
		return retryResult;
	}

	let sharedMusic = null;
	function getSharedMusic() {
		if (!sharedMusic) {
			const { createMusic } = require("./fca-zk/music");
			sharedMusic = createMusic({}, null, null, null, {
				fetchImpl: deps.fetchImpl || null
			});
		}
		return sharedMusic;
	}

	// v2.9.1: hard timeouts so a hung search/send can never
	// leave _music silent (the command also guards, this
	// protects every caller of the music surface).
	function musicTimeout(promise, ms, label) {
		return new Promise((resolve, reject) => {
			const musicTimer = setTimeout(() => {
				const err = new Error(`${label} timed out after ${ms}ms`);
				err.zkErrorClass = "network";
				err.code = "ZK_TIMEOUT";
				reject(err);
			}, ms);
			Promise.resolve(promise).then(
				(v) => { clearTimeout(musicTimer); resolve(v); },
				(e) => { clearTimeout(musicTimer); reject(e); }
			);
		});
	}

	api.searchMusic = function (query, opts, callback) {
		if (typeof opts === "function") {
			callback = opts;
			opts = {};
		}
		const promise = musicTimeout((async () => {
			if (rawSearchMusic) return rawSearchMusic.call(api, query, opts || {});
			return getSharedMusic().searchMusic(query, opts || {});
		})(), 4000, "Music search");
		if (typeof callback === "function")
			promise.then((v) => callback(null, v), (e) => callback(e));
		return promise;
	};

	api.getMusicPreview = function (track, opts, callback) {
		if (typeof opts === "function") {
			callback = opts;
			opts = {};
		}
		const promise = musicTimeout((async () => {
			if (rawGetMusicPreview) return rawGetMusicPreview.call(api, track, opts || {});
			return getSharedMusic().getMusicPreview(track, opts || {});
		})(), 8000, "Music preview");
		if (typeof callback === "function")
			promise.then((v) => callback(null, v), (e) => callback(e));
		return promise;
	};

	// v2.9.96 true-native effects: FCA ZK ships api.zkNative
	// (LS power-up text effects — strict, no plain
	// degradation). Engines without it get a
	// shared core over their lsTask when one exists;
	// without an LS transport the native sends throw
	// ZK_NATIVE_LS_UNAVAILABLE instead of faking native.
	if (!api.zkNative || typeof api.zkNative.sendTextEffect !== "function") {
		const { createNativeEffects } = require("./fca-zk/nativeEffects");
		api.zkNative = createNativeEffects({
			lsTask: typeof api.lsTask === "function" ? (opts) => api.lsTask(opts) : null,
			verifySent: typeof api.zkVerifySent === "function"
				? (threadID, messageID) => api.zkVerifySent(threadID, messageID)
				: null,
			log: (line) => { try { log.info("nativeEffects", line); } catch (_) { /* logging must never break a send */ } }
		});
	}

	// v3.2.1 pacing coverage: reactions, edits and unsends
	// are Facebook-visible actions too — route them through
	// the same global send bucket (1 token each, no
	// per-thread spacing) so a react/edit burst cannot
	// outrun the message pacing. Pacing must never break
	// the action: any pacer failure proceeds immediately.
	async function paceGlobalAction() {
		try {
			const pacer = getSendPacer();
			if (pacer && typeof pacer.acquireGlobal === "function")
				await pacer.acquireGlobal();
		} catch (_) { /* pacing must never break an action */ }
	}

	const rawSetMessageReaction = typeof api.setMessageReaction === "function" ? api.setMessageReaction : null;
	if (rawSetMessageReaction) {
		api.setMessageReaction = function (...args) {
			return (async () => {
				await paceGlobalAction();
				return rawSetMessageReaction.apply(api, args);
			})();
		};
	}

	const rawEditMessage = typeof api.editMessage === "function" ? api.editMessage : null;
	if (rawEditMessage) {
		api.editMessage = function (...args) {
			return (async () => {
				await paceGlobalAction();
				return rawEditMessage.apply(api, args);
			})();
		};
	}

	// v2.9.15 unsend: normalize unsendMessage across engines.
	// Some engines' unsendMessage(messageID, threadID,
	// callback) needs threadID (LS label-33 thread_key) —
	// without it the task is ignored and its promise never
	// settles. FCA ZK unsendMessage(messageID, callback)
	// takes no
	// threadID. Callers (utils message.unsend, angry-react
	// unsend) always pass (messageID, threadID, callback);
	// this wrapper routes by the raw function's arity and
	// marks the api thread-aware. Legacy engine bypasses
	// adaptApi, so utils checks the flag before passing a
	// threadID there.
	const rawUnsendMessage = typeof api.unsendMessage === "function" ? api.unsendMessage : null;
	if (rawUnsendMessage) {
		const rawNeedsThread = rawUnsendMessage.length >= 3;
		api.unsendMessage = function (messageID, threadID, callback) {
			if (typeof threadID === "function") {
				callback = threadID;
				threadID = undefined;
			}
			const promise = (async () => {
				// v3.2.1: unsends consume one global pacing token.
				await paceGlobalAction();
				// Raw functions invoke a callback themselves;
				// call without one and invoke it once here.
				if (rawNeedsThread) return rawUnsendMessage.call(api, messageID, threadID);
				return rawUnsendMessage.call(api, messageID);
			})();
			if (typeof callback === "function")
				promise.then((v) => callback(null, v), (e) => callback(e));
			return promise;
		};
		api.__zkUnsendThreadAware = true;
	}

	api.sendMessage = function (msg, threadID, callback, replyToMessage, isSingleUser) {
		const promise = doSend(msg, threadID, replyToMessage, isSingleUser);
		if (typeof callback === "function")
			promise.then((v) => callback(null, v), (e) => callback(e));
		return promise;
	};

	function clearWatchdog() {
		if (state.watchdog) {
			clearTimeout(state.watchdog);
			state.watchdog = null;
		}
	}

	function callerFrame() {
		try {
			const lines = String(new Error().stack || "").split("\n");
			const frame = (lines[3] || lines[2] || "").trim();
			return scrubString(frame).slice(0, 140);
		} catch (_) {
			return "";
		}
	}

	function listenLog(message) {
		log.info("listenMqtt", `[ZK Listen] ${message} (ZK Bot)`);
	}

	// Serialize every raw start/stop so a new listen can
	// never begin while a previous stop is still ending inside
	// the raw engine (its ending flag would skip getSeqID
	// and, with
	// autoReconnect off, the listener would stay dead).
	function enqueue(op) {
		const run = () => Promise.resolve().then(op);
		state.queue = state.queue.then(run, run);
		return state.queue;
	}

	function markHealthy(gen, via) {
		if (gen !== state.gen || state.stopped || state.healthy) return;
		state.healthy = true;
		zkErrors.setSessionState("live", null);
		clearWatchdog();
		listenLog(`healthy gen=${gen} via=${via}`);
		if (typeof state.activeCallback === "function")
			state.activeCallback(null, { type: "zk_listen_healthy", engine: engineName });
	}

	function deliver(gen, err, event) {
		if (gen !== state.gen || state.stopped || typeof state.activeCallback !== "function") return;
		const mapped = mapListenSignal(err, event, engineName);
		if (mapped.kind === "healthy") {
			markHealthy(gen, "ready");
			return;
		}
		if (mapped.kind === "session-dead") {
			zkErrors.setSessionState("dead", mapped.error.zkErrorClass);
			clearWatchdog();
			listenLog(`session-dead gen=${gen} class=${mapped.error.zkErrorClass}`);
			if (!state.deadNotified) {
				state.deadNotified = true;
				state.activeCallback(mapped.error, null);
			}
			// Clean the dead client up (queued, so a recovery
			// re-login/listen cannot race its teardown).
			stopActive();
			return;
		}
		if (mapped.kind === "stop") {
			clearWatchdog();
			listenLog(`stop_listen gen=${gen} class=${mapped.error.zkErrorClass}`);
			state.activeCallback(mapped.error, null);
			return;
		}
		if (mapped.kind === "error") {
			listenLog(`error gen=${gen} class=${mapped.error.zkErrorClass}`);
			state.activeCallback(mapped.error, null);
			return;
		}
		// A normal event also proves the session was accepted.
		markHealthy(gen, "event");
		if (state.probeHeld) {
			// Between probe success and main-listen adoption, buffer
			// real events so none are lost in the handover.
			if (state.pendingEvents.length < 50) state.pendingEvents.push(mapped.event);
			return;
		}
		state.activeCallback(null, mapped.event);
	}

	function startWatchdog(gen) {
		clearWatchdog();
		state.watchdog = setTimeout(() => {
			state.watchdog = null;
			if (gen !== state.gen || state.stopped || state.healthy || state.deadNotified) return;
			// The raw engine knows its own socket state: a
			// connected MQTT
			// client is healthy even if /t_ms (the ready signal) is
			// slow, so never stop_listen a connected listener.
			let connected = false;
			try {
				connected = typeof api.isMqttConnected === "function" && api.isMqttConnected() === true;
			} catch (_) { connected = false; }
			if (connected) {
				listenLog(`watchdog gen=${gen}: MQTT connected but no ready yet — treating as healthy`);
				markHealthy(gen, "watchdog-connected");
				return;
			}
			log.warn("listenMqtt", `${engineName} listener did not become healthy in time — signalling stop_listen for re-listen/recovery (ZK Bot)`);
			if (typeof state.activeCallback === "function")
				state.activeCallback({ type: "stop_listen", error: "Connection refused: Server unavailable", zkErrorClass: "network" }, null);
		}, listenWatchdogMs);
		if (state.watchdog && typeof state.watchdog.unref === "function") state.watchdog.unref();
	}

	// Stop the raw the former nx engine listener of one generation and resolve
	// only when the former nx engine's own end callback fired (its _ending flag
	// is reset by then). Idempotent per generation: a second stop
	// never re-invokes the former nx engine's stopListening.
	function rawStop(gen) {
		if (!state.rawEmitter || state.rawGen !== gen) return Promise.resolve();
		if (state.stopPromise && state.stopGen === gen) return state.stopPromise;
		const rawEmitter = state.rawEmitter;
		const rawStopFn = state.rawStop;
		listenLog(`stop requested gen=${gen} caller=${callerFrame()}`);
		state.stopGen = gen;
		state.stopPromise = new Promise((resolve) => {
			let doneCalled = false;
			const done = () => {
				if (doneCalled) return;
				doneCalled = true;
				clearTimeout(cap);
				if (state.rawGen === gen) {
					state.rawEmitter = null;
					state.rawStop = null;
				}
				listenLog(`stop completed gen=${gen}`);
				resolve();
			};
			// Hard cap only against a truly stuck emitter; the
			// raw engine
			// ends in ~5s worst case (unsubscribe timeout), so 30s
			// keeps the next listen safely behind the real end.
			const cap = setTimeout(() => {
				log.warn("listenMqtt", `[ZK Listen] stop gen=${gen} did not complete in 30s — proceeding (ZK Bot)`);
				done();
			}, 30000);
			if (cap && typeof cap.unref === "function") cap.unref();
			try {
				if (typeof rawEmitter.stopListening === "function") {
					const maybePromise = rawEmitter.stopListening(done);
					if (maybePromise && typeof maybePromise.then === "function")
						maybePromise.then(done, done);
				} else if (typeof rawEmitter.stopListeningAsync === "function") {
					rawEmitter.stopListeningAsync().then(done, done);
				} else if (typeof rawStopFn === "function")
					rawStopFn(done);
				else if (typeof api.stopListenMqtt === "function")
					api.stopListenMqtt(done);
				else done();
			} catch (_) {
				done();
			}
		});
		return state.stopPromise;
	}

	function stopActive(cb) {
		state.stopped = true;
		state.probeHeld = false;
		state.pendingEvents = [];
		clearWatchdog();
		const gen = state.rawGen;
		const promise = enqueue(() => rawStop(gen));
		if (typeof cb === "function") promise.then(() => cb(), () => cb());
		return promise;
	}

	function zkListenMqtt(callback) {
		const emitter = new EventEmitter();
		emitter.stopListening = (cb) => stopActive(cb);
		emitter.stopListeningAsync = () => stopActive();
		if (typeof callback !== "function") {
			callback = (err, event) => {
				if (err) emitter.emit("error", err);
				else emitter.emit("message", event);
			};
		}
		// Probe handover: the verification probe already holds a
		// healthy raw listener — adopt it instead of stop/start.
		if (state.probeHeld && state.rawEmitter && state.healthy && !state.stopped) {
			state.probeHeld = false;
			state.activeCallback = callback;
			state.activeEmitter = emitter;
			listenLog(`adopted probe listener gen=${state.gen}`);
			const buffered = state.pendingEvents;
			state.pendingEvents = [];
			setImmediate(() => {
				if (state.stopped || state.activeCallback !== callback) return;
				callback(null, { type: "zk_listen_healthy", engine: engineName });
				for (const event of buffered) callback(null, event);
			});
			return emitter;
		}
		const gen = ++state.gen;
		state.stopped = false;
		state.healthy = false;
		state.deadNotified = false;
		state.probeHeld = false;
		state.pendingEvents = [];
		state.activeCallback = callback;
		state.activeEmitter = emitter;
		listenLog(`start queued gen=${gen}`);
		enqueue(async () => {
			// Exactly one raw listener at a time: fully end the
			// previous generation before starting this one.
			if (state.rawEmitter && state.rawGen !== gen)
				await rawStop(state.rawGen);
			if (gen !== state.gen || state.stopped) return;
			if (!rawListen) {
				deliver(gen, new Error(`${engineName} listenMqtt is unavailable`), null);
				return;
			}
			try {
				state.rawGen = gen;
				state.rawEmitter = rawListen.call(api, (err, event) => deliver(gen, err, event));
				listenLog(`raw listen started gen=${gen}`);
			} catch (err) {
				deliver(gen, err, null);
				return;
			}
			// The raw engine installs its own api.stopListening
			// during
			// listen; capture it for rawStop, then restore ours.
			if (typeof api.stopListening === "function" && api.stopListening !== emitter.stopListening)
				state.rawStop = api.stopListening;
			api.stopListening = (cb) => stopActive(cb);
			api.stopListeningAsync = () => stopActive();
			if (gen === state.gen && !state.stopped) startWatchdog(gen);
		});
		return emitter;
	}

	api.listenMqtt = zkListenMqtt;
	api.listen = zkListenMqtt;
	api.stopListening = (cb) => stopActive(cb);
	api.stopListeningAsync = () => stopActive();

	api.zkVerifyMessagingSession = function (callback) {
		const promise = new Promise((resolve, reject) => {
			if (state.rawEmitter && state.healthy && !state.stopped) {
				// Already listening healthily: adoptable by the main
				// listen call, no stop/start needed.
				state.probeHeld = true;
				resolve({ seqId: null, engine: engineName, verifiedVia: "mqtt" });
				return;
			}
			let settled = false;
			const finish = (err, value) => {
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				if (err) {
					// Failed probe: end the raw listener (queued)
					// before rejecting, so recovery re-login never
					// races its teardown.
					stopActive().then(() => reject(err), () => reject(err));
				} else {
					// Success: KEEP the listener alive for the main
					// listen call to adopt (probe handover) — the
					// old stop-then-relisten raced the raw engine's async
					// end and poisoned the real listener.
					state.probeHeld = true;
					resolve(value);
				}
			};
			const timer = setTimeout(() => {
				// v2.8.9: same connected-socket rule at timeout —
				// a live MQTT connection verifies the session even
				// if the ready signal is slow.
				let connected = false;
				try {
					connected = typeof api.isMqttConnected === "function" && api.isMqttConnected() === true;
				} catch (_) { connected = false; }
				if (connected) {
					zkErrors.setSessionState("live", null);
					finish(null, { seqId: null, engine: engineName, verifiedVia: "mqtt-connected" });
					return;
				}
				const err = new Error(`Messaging session verification timed out (${engineName} listener did not become healthy)`);
				err.zkErrorClass = "network";
				err.zkSessionDead = false;
				finish(err);
			}, verifyTimeoutMs);
			if (timer && typeof timer.unref === "function") timer.unref();
			zkListenMqtt((err, event) => {
				if (err) {
					const cls = err.zkErrorClass || zkErrors.classifyError(err).class;
					// v2.8.9: a network-class probe error must never
					// kill a session whose MQTT socket is actually
					// connected (same rule as the listen watchdog):
					// The raw engine knows its own socket state, and a
					// connected client proves the session was
					// accepted. Auth/checkpoint still reject.
					if (cls === "network") {
						let connected = false;
						try {
							connected = typeof api.isMqttConnected === "function" && api.isMqttConnected() === true;
						} catch (_) { connected = false; }
						if (connected) {
							zkErrors.setSessionState("live", null);
							finish(null, { seqId: null, engine: engineName, verifiedVia: "mqtt-connected" });
							return;
						}
					}
					const wrapped = new Error(err.error || err.message || "Session verification failed");
					wrapped.zkErrorClass = cls;
					wrapped.zkSessionDead = cls === "auth" || cls === "checkpoint";
					finish(wrapped);
					return;
				}
				if (event && event.type === "zk_listen_healthy") {
					zkErrors.setSessionState("live", null);
					finish(null, { seqId: null, engine: engineName, verifiedVia: "mqtt" });
				}
			});
		});
		if (typeof callback === "function") {
			promise.then((v) => callback(null, v), (e) => callback(e));
			return undefined;
		}
		return promise;
	};

	api.zkGetEngineState = function () {
		return {
			engine: engineName,
			healthy: state.healthy,
			deadNotified: state.deadNotified,
			listening: Boolean(state.activeEmitter && !state.stopped),
			gen: state.gen,
			rawGen: state.rawGen,
			probeHeld: state.probeHeld,
			rawListening: Boolean(state.rawEmitter)
		};
	};

	return api;
}

function createEngineLogin(legacyLogin, deps = {}) {
	const env = deps.env || process.env;
	const log = deps.log || require("npmlog");
	// v2.9.88: FCA ZK is the local "fca-zk" package;
	// v2.9.89: npm workspace (root package.json lists
	// "fca-zk": "^2.5.0", workspaces: fb-chat-api/fca-zk).
	// Require it by package name; fall back to the relative
	// path if an install ever skipped the link.
	const loadZkLogin = typeof deps.loadZkLogin === "function"
		? deps.loadZkLogin
		: () => {
			try {
				return require("fca-zk");
			} catch (_) {
				return require("./fca-zk");
			}
		};

	return function engineLogin(credentials, options, callback) {
		if (typeof options === "function") {
			callback = options;
			options = {};
		}
		let returnPromise;
		if (typeof callback !== "function") {
			returnPromise = new Promise((resolve, reject) => {
				callback = (err, api) => (err ? reject(err) : resolve(api));
			});
		}
		const engine = normalizeEngineName(env.ZK_FCA_ENGINE);
		if (isRemovedEngineName(env.ZK_FCA_ENGINE))
			log.info("zkEngine", `[FCA ZK] nx engine removed — using zk (ZK_FCA_ENGINE=${env.ZK_FCA_ENGINE}) (ZK Bot)`);
		log.info("zkEngine", `FCA engine: ${engine === "legacy" ? "legacy" : "FCA ZK"} (ZK_FCA_ENGINE=${env.ZK_FCA_ENGINE || "default"}) (ZK Bot)`);

		const callLegacy = () => {
			// Legacy keeps its own built-in lifecycle; tag the engine
			// name for status reporting without adapting the surface.
			const taggedCallback = (err, api) => {
				if (!err && api && typeof api === "object") {
					api.zkEngine = "legacy";
				}
				return callback(err, api);
			};
			const legacyResult = legacyLogin(credentials, options, taggedCallback);
			return returnPromise || legacyResult;
		};
		if (engine === "legacy") return callLegacy();

		const src = credentials && typeof credentials === "object" ? credentials : {};
		const engineCredentials = {};
		if (src.appState != null) engineCredentials.appState = normalizeAppState(src.appState);
		else if (src.Cookie) engineCredentials.Cookie = src.Cookie;
		else if (src.email && src.password) {
			engineCredentials.email = src.email;
			engineCredentials.password = src.password;
		}
		const keyNames = Array.isArray(engineCredentials.appState)
			? engineCredentials.appState.map((c) => c.key).filter(Boolean)
			: [];

		const loginWith = (engineName, loginFn) => {
			log.info("zkEngine", `${engineName} login with appstate keys: ${keyNames.join(", ") || "(none)"} (values not logged) (ZK Bot)`);
			const mappedOptions = mapZkOptions(options, env);
			let settled = false;
			const done = (err, api) => {
				if (settled) return;
				settled = true;
				if (err) return callback(classifyEngineLoginError(err));
				try {
					adaptApi(api, deps, engineName);
				} catch (adaptErr) {
					const summary = zkForensics.summarizeError(adaptErr);
					log.error("zkEngine", `${engineName} adapter failed [${summary.errorClass}] ${summary.errorName}: ${summary.errorMessage} (ZK Bot)`);
					return callback(classifyEngineLoginError(adaptErr));
				}
				log.info("zkEngine", `${engineName} login OK — adapter active (ZK Bot)`);
				return callback(null, api);
			};
			try {
				const maybePromise = loginFn(engineCredentials, mappedOptions, done);
				if (maybePromise && typeof maybePromise.then === "function")
					maybePromise.then((api) => done(null, api), (err) => done(err));
			} catch (err) {
				done(err);
			}
			return returnPromise;
		};

		const loadEngine = (engineName, loader) => {
			let mod;
			try {
				mod = loader();
			} catch (loadErr) {
				const summary = zkForensics.summarizeError(loadErr);
				log.error("zkEngine", `${engineName} failed to load [${summary.errorClass}] ${summary.errorName}: ${summary.errorMessage} (ZK Bot)`);
				return null;
			}
			const loginFn = (mod && (mod.login || mod.default)) || mod;
			if (typeof loginFn !== "function") {
				log.error("zkEngine", `${engineName} module has no login function (ZK Bot)`);
				return null;
			}
			return loginFn;
		};

		const zkLogin = loadEngine("zk", loadZkLogin);
		if (!zkLogin) {
			log.error("zkEngine", "FCA ZK unavailable — falling back to legacy engine (ZK Bot)");
			return callLegacy();
		}
		return loginWith("zk", zkLogin);
	};
}

module.exports = {
	createEngineLogin,
	adaptApi,
	normalizeEngineName,
	isRemovedEngineName,
	normalizeAppState,
	normalizeGetAppState,
	mapZkOptions,
	ZK_CANONICAL_UA,
	EFFECT_ID_BY_NAME,
	resolveZkEffectId,
	stripEffectFields,
	mapListenSignal,
	classifyEngineLoginError,
	sessionDeadError,
	// v2.3.7 send reliability (exported for tests)
	isAckTimeout: (err) => /timeout waiting for ack|mqtt sendmessage timed out|ack timeout|mqtt response timeout/i.test(String((err && (err.error || err.message)) || err || ""))
};
