"use strict";

/**
 * FCA ZK — original Messenger engine by ZK Zihad (v2.5.0).
 *
 * A from-scratch appstate/GraphQL/MQTT engine for ZK Bot. It does
 * not copy the former nx engine or the bundled legacy fb-chat-api; it implements
 * the protocol surface ZK Bot actually uses:
 *
 *   - appstate cookie login (homepage + messages token extraction,
 *     multi-pattern fb_dtsg, checkpoint/auth classification)
 *   - GraphQL getSeqID (doc 3336396659757871, INBOX/PENDING/OTHER)
 *   - MQTT-over-WSS sync (/t_ms healthy signal, delta parsing into
 *     GoatBot event shapes)
 *   - sendMessage via the native Lightspeed label-46 task
 *     (v2.9.37, /ls_req + /ls_resp ack routing in mqtt.js) with
 *     MQTT /send_message2 and HTTP /messaging/send/ fallbacks
 *     (OldMessage), numeric text effects 1-5 (incl. magic) with
 *     power-up fields, native stickers (send_type 2), mentions,
 *     replies and attachment upload
 *   - music: iTunes search + 30s preview audio with a
 *     trackId disk cache (v3.1.1; the native sticker
 *     chase was dropped — _music is fast audio-only)
 *   - typing (LS label-3 signal), reactions (LS label 29),
 *     unsend (LS label 33), read receipts (/mark_thread),
 *     delivery receipts, message requests, thread/user info,
 *     thread history, group actions, avatar/photo URL
 *     helpers, fb_dtsg refresh and authenticated HTTP helpers
 *   - session-token refresh (v2.8.3): while listening healthily,
 *     periodically re-fetch fb_dtsg and persist the appstate when
 *     the cookie set changed (config.antiSuspend.tokenRefreshMs,
 *     default 30 min, 0 disables; skipped in checkpoint-quiet
 *     mode; auth/checkpoint failures hand over to recovery)
 *
 * The engine is consumed through fb-chat-api/zkEngine.js
 * (ZK_FCA_ENGINE=zk), which adds the shared lifecycle queue,
 * probe handover, watchdog, send-fallback policy and recovery
 * wiring. ZK is opt-in until live-proven; nx remains the default.
 *
 * SECURITY: cookie/appstate/token VALUES are never logged here.
 */

const { EventEmitter } = require("events");
const zkErrors = require("../src/zkErrors");
const { createSession } = require("./session");
const { createHttpClient, parseFacebookJson } = require("./http");
const { loginWithAppState, refreshFbDtsg } = require("./login");
const { createGraphql } = require("./graphql");
const { createInfo } = require("./info");
const { createMqttListener } = require("./mqtt");
const { createSender } = require("./send");
const { createActions } = require("./actions");
const { createMusic } = require("./music");
const { createNativeEffects } = require("./nativeEffects");
const { createTokenRefresher, resolveTokenRefreshMs } = require("./tokenRefresh");

function dual(promise, callback) {
	if (typeof callback === "function")
		promise.then((v) => callback(null, v), (e) => callback(e));
	return promise;
}

function classified(message, cls, extra = {}) {
	const err = new Error(message);
	err.zkErrorClass = cls;
	err.zkSessionDead = cls === "auth" || cls === "checkpoint";
	Object.assign(err, extra);
	return err;
}

function notImplemented(name) {
	return function () {
		const callback = [...arguments].find((a) => typeof a === "function");
		const promise = Promise.reject(classified(
			`${name} is not implemented in FCA ZK v1 (not used by ZK Bot commands)`,
			"unknown",
			{ code: "ZK_NOT_IMPLEMENTED" }
		));
		return dual(promise, callback);
	};
}

function buildApi(session, deps = {}) {
	const http = session.http || createHttpClient(session, deps);
	session.http = http;
	const graphql = createGraphql(session, http, deps);
	const info = createInfo(session, http, graphql, deps);
	const mqtt = createMqttListener(session, graphql, deps);
	const sender = createSender(session, http, graphql, () => mqtt, deps);
	const actions = createActions(session, http, graphql, sender);

	// ZK v2.9.37: native Lightspeed transport + fetch-back
	// verification on the zk engine. lsTask routes /ls_req
	// tasks through the MQTT listener; the verifiers confirm a
	// sent message actually rendered by finding it in thread
	// history with a renderable attachment (true/false, or
	// null when history is unavailable — never throws).
	const lsTask = typeof deps.lsTask === "function"
		? deps.lsTask
		: (opts) => mqtt.publishLsTask(opts);
	async function fetchHistory(threadID, messageID) {
		if (!messageID) return null;
		let history;
		try {
			history = await info.getThreadHistory(String(threadID), 15, null);
		} catch (_) {
			return null;
		}
		if (!Array.isArray(history)) return null;
		return history.find((m) => m && String(m.messageID) === String(messageID)) || false;
	}
	async function verifyMusicSent(threadID, messageID) {
		const mine = await fetchHistory(threadID, messageID);
		if (mine == null || mine === false) return mine;
		const attachments = Array.isArray(mine.attachments) ? mine.attachments : [];
		return attachments.length > 0;
	}
	const music = createMusic(session, http, graphql, sender, {
		...deps,
		// v3.1.1: warm the pooled upload connection while
		// a music preview downloads (and once at boot).
		warmUploadHost: () => http.warmHost("https://upload.facebook.com/")
	});
	// v2.9.96: true-native text effects (LS power-up).
	// Strict LS-only sends with ack + fetch-back verify
	// and [FCA ZK Native] log lines; no plain
	// degradation. Used by _effect and the admin-only
	// _nativetest. (Native music XMA removed v3.1.1.)
	const zkNative = createNativeEffects({
		lsTask,
		fetchHistoryMessage: fetchHistory,
		verifySent: typeof deps.verifySent === "function" ? deps.verifySent : verifyMusicSent,
		log: (line) => { try { require("npmlog").info("nativeEffects", line); } catch (_) { /* logging must never break a send */ } }
	});

	// ZK v2.8.3: session-token refresh. v2.9.90: failure-driven
	// only — no periodic fb_dtsg re-fetch while the session is
	// healthy. An auth-class GraphQL failure earns one refresh
	// (min-gap spaced); the appstate persists when the cookie
	// set changed, so a stale token heals without a re-login.
	// Lifecycle: start on the MQTT "ready" signal, stop on
	// stop_listen / account_inactive / explicit stopListening.
	// auth/checkpoint refresh failures hand over to the existing
	// recovery path by delivering account_inactive through the
	// active listen callback (zkEngine maps it to session-dead).
	const tokenRefreshOverrides = (deps && deps.tokenRefresh) || {};
	let activeListenDeliver = null;
	let sessionDeadDelivered = false;
	const tokenRefresher = createTokenRefresher({
		intervalMs: tokenRefreshOverrides.intervalMs != null
			? tokenRefreshOverrides.intervalMs
			: resolveTokenRefreshMs(
				deps.config
				|| (typeof global !== "undefined" && global.GoatBot && global.GoatBot.config)
				|| {}
			),
		refreshDtsg: tokenRefreshOverrides.refreshDtsg
			|| (() => refreshFbDtsg(session, http, deps)),
		getAppState: () => session.getAppState(),
		isListenerHealthy: tokenRefreshOverrides.isListenerHealthy || (() => {
			const s = mqtt.getState();
			return Boolean(s.healthy && !s.stopped && !s.failed);
		}),
		isQuietActive: tokenRefreshOverrides.isQuietActive,
		persistAppState: tokenRefreshOverrides.persistAppState,
		onSessionDead: tokenRefreshOverrides.onSessionDead || ((deadErr) => {
			zkErrors.setSessionState("dead", deadErr.zkErrorClass);
			const deliver = activeListenDeliver;
			Promise.resolve(mqtt.stopListeningAsync()).catch(() => {});
			if (deliver && !sessionDeadDelivered) {
				sessionDeadDelivered = true;
				try {
					deliver({
						type: "account_inactive",
						reason: deadErr.zkErrorClass === "checkpoint" ? "login_blocked" : "not_logged_in",
						error: deadErr.message
					}, null);
				} catch (_) {
					/* recovery handover must never throw */
				}
			}
		}),
		log: deps.log,
		minGapMs: tokenRefreshOverrides.minGapMs,
		now: tokenRefreshOverrides.now
	});

	// v2.9.90: route auth-class GraphQL failures to the
	// failure-driven refresher. info/sender/music hold this
	// same graphql object, so wrapping its methods here covers
	// every caller; the original error always rethrows.
	for (const method of ["postGraphql", "postBatch", "getSeqIDWithRaw", "getSeqID"]) {
		const original = graphql[method];
		if (typeof original !== "function") continue;
		graphql[method] = async (...args) => {
			try {
				return await original(...args);
			} catch (err) {
				try {
					tokenRefresher.notifyAuthFailure(err).catch(() => {});
				} catch (_) { /* refresh routing must never mask the real error */ }
				throw err;
			}
		};
	}

	// Observe raw MQTT lifecycle signals for the refresher. The
	// listener delivers control signals as the first callback
	// argument ({type:"ready"|"account_inactive"|"stop_listen"}).
	function observeListenSignal(err) {
		if (!err || typeof err !== "object") return;
		if (err.type === "ready") {
			sessionDeadDelivered = false;
			tokenRefresher.start();
		} else if (err.type === "account_inactive") {
			tokenRefresher.stop("account_inactive");
		} else if (err.type === "stop_listen") {
			tokenRefresher.stop("stop_listen");
		}
	}

	// GoatBot commands (all/ban) read event.participantIDs, but
	// Messenger message deltas do not always carry the roster.
	// Cache rosters from thread info/list calls and enrich group
	// message events (bounded wait; failures deliver unenriched).
	const participantCache = new Map();
	const participantPending = new Map();
	const PARTICIPANT_CACHE_MS = 10 * 60 * 1000;
	function cacheParticipants(threadID, ids) {
		if (!threadID || !Array.isArray(ids) || !ids.length) return;
		participantCache.set(String(threadID), {
			ids: [...new Set(ids.map(String).filter(Boolean))],
			at: Date.now()
		});
	}
	async function enrichEvent(event) {
		if (!event || typeof event !== "object" || !event.threadID) return event;
		const threadID = String(event.threadID);
		if (event.type === "event" && event.logMessageData) {
			const cached = participantCache.get(threadID);
			if (cached && event.logMessageType === "log:subscribe") {
				const added = (event.logMessageData.addedParticipants || []).map((p) => p.userFbId).filter(Boolean);
				cacheParticipants(threadID, [...cached.ids, ...added]);
			}
			if (cached && event.logMessageType === "log:unsubscribe" && event.logMessageData.leftParticipantFbId) {
				cacheParticipants(threadID, cached.ids.filter((id) => id !== String(event.logMessageData.leftParticipantFbId)));
			}
			if (!event.participantIDs || !event.participantIDs.length) {
				const fresh = participantCache.get(threadID);
				if (fresh) event.participantIDs = fresh.ids;
			}
			return event;
		}
		if (!["message", "message_reply", "message_unsend", "message_reaction"].includes(event.type))
			return event;
		if (Array.isArray(event.participantIDs) && event.participantIDs.length) {
			cacheParticipants(threadID, event.participantIDs);
			return event;
		}
		if (!event.isGroup) {
			event.participantIDs = [...new Set([event.senderID || event.userID, session.getCurrentUserID()].filter(Boolean).map(String))];
			return event;
		}
		const cached = participantCache.get(threadID);
		if (cached && Date.now() - cached.at < PARTICIPANT_CACHE_MS) {
			event.participantIDs = cached.ids;
			return event;
		}
		try {
			if (!participantPending.has(threadID)) {
				const pending = info.getThreadInfo(threadID)
					.catch(() => null)
					.finally(() => participantPending.delete(threadID));
				participantPending.set(threadID, pending);
			}
			const threadInfo = await Promise.race([
				participantPending.get(threadID),
				new Promise((resolve) => setTimeout(() => resolve(null), 1500))
			]);
			if (threadInfo && Array.isArray(threadInfo.participantIDs) && threadInfo.participantIDs.length) {
				cacheParticipants(threadID, threadInfo.participantIDs);
				event.participantIDs = threadInfo.participantIDs.map(String);
			}
		} catch (_) {
			// enrichment is best-effort; delivery must not fail on it
		}
		return event;
	}

	const api = {
		zkEngine: "zk",
		zkSession: session,

		setOptions(options, callback) {
			const promise = Promise.resolve().then(() => session.setOptions(options || {}));
			return dual(promise, callback);
		},
		getCurrentUserID() {
			return session.getCurrentUserID();
		},
		getAppState() {
			return session.getAppState();
		},

		listenMqtt(callback) {
			const deliver = async (err, event) => {
				observeListenSignal(err);
				if (!err && event) event = await enrichEvent(event);
				if (!err && event && (event.type === "message" || event.type === "message_reply")) {
					// Fire-and-forget receipts; never block delivery.
					if (session.options.autoMarkDelivery && event.threadID && event.messageID)
						Promise.resolve(actions.markAsDelivered(event.threadID, event.messageID)).catch(() => {});
					if (session.options.autoMarkRead && event.threadID)
						Promise.resolve(actions.markAsRead(event.threadID)).catch(() => {});
				}
				if (typeof callback === "function") callback(err, event);
				return event;
			};
			activeListenDeliver = deliver;
			if (typeof callback === "function") return mqtt.listen(deliver);
			const emitter = new EventEmitter();
			emitter.stopListening = (cb) => api.stopListening(cb);
			emitter.stopListeningAsync = () => api.stopListeningAsync();
			activeListenDeliver = (err, event) => {
				observeListenSignal(err);
				if (err) emitter.emit("error", err);
				else emitter.emit("message", event);
			};
			mqtt.listen(async (err, event) => {
				observeListenSignal(err);
				const enriched = err ? null : await enrichEvent(event);
				if (err) emitter.emit("error", err);
				else emitter.emit("message", enriched);
			});
			return emitter;
		},
		stopListening(callback) {
			tokenRefresher.stop("stopListening");
			return mqtt.stopListening(callback);
		},
		stopListeningAsync() {
			tokenRefresher.stop("stopListening");
			return mqtt.stopListeningAsync();
		},
		stopListenMqtt(callback) {
			tokenRefresher.stop("stopListening");
			return mqtt.stopListening(callback);
		},
		zkTokenRefresh: {
			start: () => tokenRefresher.start(),
			stop: () => tokenRefresher.stop("manual"),
			refreshNow: () => tokenRefresher.refreshNow("manual"),
			getState: () => tokenRefresher.getState()
		},
		isMqttConnected() {
			return mqtt.isConnected();
		},
		zkGetMqttState() {
			return mqtt.getState();
		},
		getSeqID(options, callback) {
			if (typeof options === "function") {
				callback = options;
				options = {};
			}
			return dual(graphql.getSeqID(options || {}), callback);
		},

		sendMessage: sender.sendMessage,
		OldMessage: sender.OldMessage,
		zkSendHttp: sender.zkSendHttp,
		sendTypingIndicator: sender.sendTypingIndicator,
		uploadAttachment: sender.uploadAttachment,
		searchMusic: music.searchMusic,
		getMusicPreview: music.getMusicPreview,
		zkNative,
		// ZK v2.9.37: native Lightspeed surface (adapter parity
		// with the nx api.lsTask) + fetch-back verifiers.
		lsTask,
		zkVerifySent: verifyMusicSent,

		getUserInfo: info.getUserInfo,
		getThreadInfo(threadID, callback) {
			const promise = info.getThreadInfo(threadID, callback);
			Promise.resolve(promise).then((threadInfo) => {
				if (threadInfo) cacheParticipants(threadInfo.threadID || threadID, threadInfo.participantIDs);
			}, () => {});
			return promise;
		},
		getThreadList(limit, timestamp, tags, callback) {
			const promise = info.getThreadList(limit, timestamp, tags, callback);
			Promise.resolve(promise).then((threads) => {
				if (Array.isArray(threads))
					for (const t of threads) cacheParticipants(t.threadID, t.participantIDs);
			}, () => {});
			return promise;
		},
		getThreadHistory: info.getThreadHistory,
		getMessage: info.getMessage,
		getEmojiUrl: info.getEmojiUrl,
		resolvePhotoUrl: info.resolvePhotoUrl,

		setMessageReaction: actions.setMessageReaction,
		unsendMessage: actions.unsendMessage,
		editMessage: actions.editMessage,
		markAsRead: actions.markAsRead,
		markAsDelivered: actions.markAsDelivered,
		markAsSeen: actions.markAsSeen,
		markAsReadAll: actions.markAsReadAll,
		handleMessageRequest: actions.handleMessageRequest,
		addUserToGroup: actions.addUserToGroup,
		removeUserFromGroup: actions.removeUserFromGroup,
		leaveThread: actions.leaveThread,
		changeNickname: actions.changeNickname,
		setTitle: actions.setTitle,
		changeThreadColor: actions.changeThreadColor,
		changeThreadEmoji: actions.changeThreadEmoji,
		changeGroupImage: actions.changeGroupImage,
		changeAvatar: actions.changeAvatar,
		changeAdminStatus: actions.changeAdminStatus,
		createNewGroup: actions.createNewGroup,
		getFriendRequests: actions.getFriendRequests,
		handleFriendRequest: actions.handleFriendRequest,

		refreshFb_dtsg(callback) {
			return dual(refreshFbDtsg(session, http, deps), callback);
		},

		httpGet(url, callback) {
			const promise = http.get(url).then((res) => res.text);
			return dual(promise, callback);
		},
		httpPost(url, form, callback) {
			if (typeof form === "function") {
				callback = form;
				form = {};
			}
			const promise = http.postForm(url, form || {}).then((res) => {
				try {
					return parseFacebookJson(res.text);
				} catch (_) {
					return res.text;
				}
			});
			return dual(promise, callback);
		},
		httpPostFormData(url, form, callback) {
			if (typeof form === "function") {
				callback = form;
				form = {};
			}
			const promise = (async () => {
				const fields = form || {};
				const hasFile = Object.values(fields).some((v) =>
					Buffer.isBuffer(v) || (v && typeof v === "object" && (v.buffer || v.path || typeof v.pipe === "function"))
				);
				const res = hasFile
					? await http.postMultipart(url, fields)
					: await http.postForm(url, fields);
				try {
					return parseFacebookJson(res.text);
				} catch (_) {
					return res.text;
				}
			})();
			return dual(promise, callback);
		},

		threadColors(callback) {
			const colors = [
				{ id: "196241301102133", name: "Default" },
				{ id: "3259963564026002", name: "Love" },
				{ id: "234137870477637", name: "Pride" },
				{ id: "2058653964378555", name: "Ocean" },
				{ id: "175615189761153", name: "Forest" }
			];
			return dual(Promise.resolve(colors), callback);
		},
		logout(callback) {
			// Local logout only: stop listening. Invalidating the
			// Facebook session server-side is deliberately not done
			// (the saved appstate stays usable for the next start).
			tokenRefresher.stop("logout");
			return dual(mqtt.stopListeningAsync().then(() => true), callback);
		},

		// Legacy surface ZK Bot commands do not call. Explicit
		// classified stubs beat silent undefined-function crashes.
		getFriendsList: notImplemented("getFriendsList"),
		getUserID: notImplemented("getUserID"),
		searchForThread: notImplemented("searchForThread"),
		getThreadPictures: notImplemented("getThreadPictures"),
		forwardAttachment: notImplemented("forwardAttachment"),
		deleteMessage: notImplemented("deleteMessage"),
		createPoll: notImplemented("createPoll"),
		muteThread: notImplemented("muteThread"),
		unfriend: notImplemented("unfriend"),
		changeBio: notImplemented("changeBio"),
		changeBlockedStatus: notImplemented("changeBlockedStatus"),
		changeArchivedStatus: notImplemented("changeArchivedStatus"),
		setPostReaction: notImplemented("setPostReaction"),
		deleteThread: notImplemented("deleteThread"),
		addExternalModule: notImplemented("addExternalModule")
	};
	api.listen = api.listenMqtt;
	api.postFormData = api.httpPostFormData;
	return api;
}

function createZkLogin(deps = {}) {
	return function zkLogin(credentials, options, callback) {
		if (typeof options === "function") {
			callback = options;
			options = {};
		}
		const promise = (async () => {
			const src = credentials && typeof credentials === "object" ? credentials : {};
			if (src.appState == null && !src.Cookie) {
				throw classified(
					"FCA ZK requires appState cookie login (credential fallback must produce an appState first)",
					"validation",
					{ zkReason: "appstate_required" }
				);
			}
			const session = await loginWithAppState(src, options || {}, deps);
			const api = buildApi(session, deps);
			zkErrors.setSessionState("live", null);
			return api;
		})().catch((err) => {
			const c = zkErrors.classifyError(err);
			if (c.class === "auth" || c.class === "checkpoint")
				zkErrors.setSessionState("dead", c.class);
			throw err;
		});
		return dual(promise, callback);
	};
}

const login = createZkLogin();

module.exports = login;
module.exports.login = login;
module.exports.createZkLogin = createZkLogin;
module.exports.buildApi = buildApi;
module.exports.createSession = createSession;
module.exports.createTokenRefresher = createTokenRefresher;
module.exports.resolveTokenRefreshMs = resolveTokenRefreshMs;
