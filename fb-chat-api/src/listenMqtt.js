/* eslint-disable no-redeclare */
"use strict";
const utils = require("../utils");
const log = require("npmlog");
const mqtt = require('mqtt');
const websocket = require('websocket-stream');
const HttpsProxyAgent = require('https-proxy-agent');
const EventEmitter = require('events');
const zkErrors = require("./zkErrors");
const zkForensics = require("./zkForensics");
const { createReconnectController } = require("./zkReconnect");

// FCA ZK hardening (see FCA_ZK.md):
//  - mqtt.js built-in reconnect is DISABLED (reconnectPeriod: 0); all
//    reconnects go through one zkReconnect controller stored on ctx:
//    exponential backoff 5s->60s with ±30% jitter + storm spacing, single timer,
//    8 consecutive failures (or any auth/checkpoint error) escalates
//    to session-dead mode with 30-minute probes and one notification
//  - a generation counter makes events from stale clients no-ops, so
//    duplicate listeners can never pile up
//  - session-dead recovery first re-checks the cookie (clean re-login
//    path) instead of blindly re-dialling MQTT
//  - logs carry error classes only — never cookie/appState values
// Event shapes delivered to globalCallback are unchanged.

function getReconnectController(ctx) {
	if (!ctx.zkReconnect) {
		ctx.zkReconnect = createReconnectController({
			onSchedule: ({ delayMs, attempt, dead, errorClass }) => {
				log.warn(
					"listenMqtt",
					`Reconnect scheduled in ${Math.round(delayMs / 1000)}s (attempt ${attempt}${dead ? ", session-dead probe" : ""}, last error class: ${errorClass || "unknown"})`
				);
			},
			onDead: ({ errorClass }) => {
				ctx.loggedIn = false;
				zkErrors.setSessionState("dead", errorClass || "auth");
				// ctx.zkNotifyDead is refreshed on every listenMqtt() call
				// so the notification always reaches the current callback.
				if (typeof ctx.zkNotifyDead === "function") {
					try {
						ctx.zkNotifyDead(errorClass);
					} catch (_) {}
				}
			}
		});
	}
	return ctx.zkReconnect;
}

const identity = function () { };
let form = {};
let getSeqId = function () { };

const topics = [
	"/legacy_web",
	"/webrtc",
	"/rtc_multi",
	"/onevc",
	"/br_sr", //Notification
	//Need to publish /br_sr right after this
	"/sr_res",
	"/t_ms",
	"/thread_typing",
	"/orca_typing_notifications",
	"/notify_disconnect",
	//Need to publish /messenger_sync_create_queue right after this
	"/orca_presence",
	//Will receive /sr_res right here.

	"/legacy_web_mtouch"
	// "/inbox",
	// "/mercury",
	// "/messaging_events",
	// "/orca_message_notifications",
	// "/pp",
	// "/webrtc_response",
];

function listenMqtt(defaultFuncs, api, ctx, globalCallback) {
	//Don't really know what this does but I think it's for the active state?
	//TODO: Move to ctx when implemented
	const chatOn = ctx.globalOptions.online;
	const foreground = false;

	// ZK hardening: generation guard — only the newest client's events count.
	const generation = (ctx.zkMqttGeneration = (ctx.zkMqttGeneration || 0) + 1);
	const isCurrent = () => generation === ctx.zkMqttGeneration && !ctx.zkListenStopping;
	const reconnect = getReconnectController(ctx);

	ctx.zkNotifyDead = function (errorClass) {
		if (ctx.zkDeadNotified) return; // exactly one notification per dead episode
		ctx.zkDeadNotified = true;
		globalCallback({
			type: "account_inactive",
			// "Not logged in" keeps the legacy GoatBot login.js match working;
			// zkSessionDead is the explicit signal for the recovery path.
			error: "Not logged in",
			zkErrorClass: errorClass || "auth",
			zkSessionDead: true
		}, null);
	};

	// Schedule a reconnect through the single-timer backoff controller.
	// In session-dead mode (or after auth/checkpoint errors) first verify
	// the cookie is alive again — the clean re-login path — and only
	// re-dial MQTT when it is; otherwise keep probing at long intervals
	// instead of hammering Facebook and escalating a checkpoint.
	function scheduleReconnect(err) {
		if (!isCurrent()) return;
		const classified = zkErrors.classifyError(err);
		if (classified.class === "auth" || classified.class === "checkpoint") {
			// ZK v2.3.1: the session itself is not accepted (e.g. 1357004
			// "Not logged in"). Re-dialling MQTT or re-running getSeqId with
			// the same session can never fix this — stop here and hand over
			// to the re-login recovery in bot/login/login.js (fresh login
			// with the current fbstate, escalating backoff). This path is
			// deliberately NOT gated on autoReconnect: with autoReconnect
			// off (the shipped config), the old code fell through to a
			// callback shape login.js did not recognise and the listener
			// stayed dead while the bot claimed to be started.
			ctx.loggedIn = false;
			zkErrors.setSessionState("dead", classified.class);
			log.error("listenMqtt", `Session not accepted by Facebook [${classified.class}] — stopping listener, re-login recovery required`);
			ctx.zkNotifyDead(classified.class);
			return;
		}
		if (!ctx.globalOptions.autoReconnect) {
			utils.checkLiveCookie(ctx, defaultFuncs)
				.then(res => {
					globalCallback({
						type: "stop_listen",
						error: "Connection refused: Server unavailable"
					}, null);
				})
				.catch(checkErr => {
					ctx.loggedIn = false;
					zkErrors.setSessionState("dead", zkErrors.classifyError(checkErr).class);
					globalCallback({
						type: "account_inactive",
						error: "Maybe your account is blocked by facebook, please login and check at https://facebook.com"
					}, null);
				});
			return;
		}
		reconnect.schedule(function () {
			const state = reconnect.getState();
			if (state.dead || classified.class === "auth" || classified.class === "checkpoint") {
				utils.checkLiveCookie(ctx, defaultFuncs)
					.then(() => {
						if (ctx.zkListenStopping) return;
						log.info("listenMqtt", "Cookie is live again — reconnecting");
						ctx.zkDeadNotified = false;
						listenMqtt(defaultFuncs, api, ctx, globalCallback);
					})
					.catch(checkErr => {
						if (ctx.zkListenStopping) return;
						log.warn("listenMqtt", `Session still dead [${zkErrors.classifyError(checkErr).class}] — next probe at long interval`);
						// re-arm the dead-mode probe (single timer, 30 min)
						scheduleReconnect(checkErr);
					});
			} else {
				listenMqtt(defaultFuncs, api, ctx, globalCallback);
			}
		}, classified.class);
	}

	const sessionID = Math.floor(Math.random() * Number.MAX_SAFE_INTEGER) + 1;
	const GUID = utils.getGUID();
	const username = {
		u: ctx.i_userID || ctx.userID,
		s: sessionID,
		chat_on: chatOn,
		fg: foreground,
		d: GUID,
		ct: "websocket",
		//App id from facebook
		aid: "219994525426954",
		mqtt_sid: "",
		cp: 3,
		ecp: 10,
		st: [],
		pm: [],
		dc: "",
		no_auto_fg: true,
		gas: null,
		pack: [],
		a: ctx.globalOptions.userAgent,
		aids: null
	};

	const cookies = ctx.jar.getCookies('https://www.facebook.com').join('; ');

	let host;
	if (ctx.mqttEndpoint) {
		host = `${ctx.mqttEndpoint}&sid=${sessionID}&cid=${GUID}`;
	} else if (ctx.region) {
		host = `wss://edge-chat.facebook.com/chat?region=${ctx.region.toLowerCase()}&sid=${sessionID}&cid=${GUID}`;
	} else {
		host = `wss://edge-chat.facebook.com/chat?sid=${sessionID}&cid=${GUID}`;
	}

	const options = {
		clientId: 'mqttwsclient',
		protocolId: 'MQIsdp',
		protocolVersion: 3,
		username: JSON.stringify(username),
		clean: true,
		wsOptions: {
			headers: {
				Cookie: cookies,
				Origin: 'https://www.facebook.com',
				'User-Agent': ctx.globalOptions.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
				Referer: 'https://www.facebook.com/',
				Host: new URL(host).hostname
			},
			origin: 'https://www.facebook.com',
			protocolVersion: 13,
			binaryType: 'arraybuffer'
		},
		keepalive: 60,
		reschedulePings: true,
		// ZK hardening: mqtt.js auto-reconnect OFF — zkReconnect owns
		// reconnection (backoff + jitter + session-dead probes). The old
		// value (3ms) plus immediate recursion could spin in a hot loop.
		reconnectPeriod: 0
	};

	if (typeof ctx.globalOptions.proxy != "undefined") {
		const agent = new HttpsProxyAgent(ctx.globalOptions.proxy);
		options.wsOptions.agent = agent;
	}

	ctx.mqttClient = new mqtt.Client(_ => websocket(host, options.wsOptions), options);

	const mqttClient = ctx.mqttClient;

	mqttClient.on('error', function (err) {
		if (!isCurrent()) return; // stale client — ignore
		log.error("listenMqtt", zkErrors.formatErrorForLog(err));
		// Schedule BEFORE end(): end() emits 'close', and the close
		// handler's generic network classification must not pre-empt
		// this error's real class (e.g. checkpoint -> session-dead).
		scheduleReconnect(err);
		try {
			mqttClient.end();
		} catch (_) {}
	});

	mqttClient.on('close', function () {
		if (!isCurrent()) return;
		// With autoReconnect off, 'error' owns the legacy stop_listen /
		// account_inactive notification — a bare close must not double it.
		if (!ctx.globalOptions.autoReconnect) return;
		// 'error' usually fires first and already armed the single
		// reconnect timer; scheduleReconnect() dedupes via the controller.
		scheduleReconnect({ error: "mqtt connection closed", zkErrorClass: "network" });
	});

	mqttClient.on('offline', function () {
		if (!isCurrent()) return;
		log.warn("listenMqtt", "MQTT client offline — waiting for close/error to drive reconnect");
	});

	mqttClient.on('connect', function () {
		if (!isCurrent()) return;
		// ZK hardening: a real connect clears backoff/dead state.
		reconnect.reset();
		ctx.zkDeadNotified = false;
		ctx.loggedIn = true;
		zkErrors.setSessionState("live", null);
		// ZK v2.3.1: tell the login layer the listen is healthy so the
		// re-login recovery backoff resets (first successful MQTT connect
		// after a getSeqId probe). login.js intercepts this event type.
		try {
			globalCallback(null, { type: "zk_listen_healthy" });
		} catch (_) {}
		topics.forEach(function (topicsub) {
			mqttClient.subscribe(topicsub);
		});

		let topic;
		const queue = {
			sync_api_version: 10,
			max_deltas_able_to_process: 1000,
			delta_batch_size: 500,
			encoding: "JSON",
			entity_fbid: ctx.i_userID || ctx.userID
		};

		if (ctx.syncToken) {
			topic = "/messenger_sync_get_diffs";
			queue.last_seq_id = ctx.lastSeqId;
			queue.sync_token = ctx.syncToken;
		} else {
			topic = "/messenger_sync_create_queue";
			queue.initial_titan_sequence_id = ctx.lastSeqId;
			queue.device_params = null;
		}

		mqttClient.publish(topic, JSON.stringify(queue), { qos: 1, retain: false });
		// set status online
		// fix by NTKhang
		mqttClient.publish("/foreground_state", JSON.stringify({ foreground: chatOn }), { qos: 1 });
		mqttClient.publish("/set_client_settings", JSON.stringify({ make_user_available_when_in_foreground: true }), { qos: 1 });

		const rTimeout = setTimeout(function () {
			if (!isCurrent()) return;
			log.warn("listenMqtt", "No /t_ms sync within 5s — reconnecting with backoff");
			scheduleReconnect({ error: "tms_timeout: no sync response", zkErrorClass: "network" });
			try {
				mqttClient.end();
			} catch (_) {}
		}, 5000);

		ctx.tmsWait = function () {
			clearTimeout(rTimeout);
			ctx.globalOptions.emitReady ? globalCallback({
				type: "ready",
				error: null
			}) : "";
			delete ctx.tmsWait;
		};

	});

	mqttClient.on('message', function (topic, message, _packet) {
		if (!isCurrent()) return; // stale client — never deliver duplicates
		let jsonMessage = Buffer.isBuffer(message) ? Buffer.from(message).toString() : message;
		try {
			jsonMessage = JSON.parse(jsonMessage);
		}
		catch (e) {
			jsonMessage = {};
		}

		if (jsonMessage.type === "jewel_requests_add") {
			globalCallback(null, {
				type: "friend_request_received",
				actorFbId: jsonMessage.from.toString(),
				timestamp: Date.now().toString()
			});
		}
		else if (jsonMessage.type === "jewel_requests_remove_old") {
			globalCallback(null, {
				type: "friend_request_cancel",
				actorFbId: jsonMessage.from.toString(),
				timestamp: Date.now().toString()
			});
		}
		else if (topic === "/t_ms") {
			if (ctx.tmsWait && typeof ctx.tmsWait == "function") {
				ctx.tmsWait();
			}

			if (jsonMessage.firstDeltaSeqId && jsonMessage.syncToken) {
				ctx.lastSeqId = jsonMessage.firstDeltaSeqId;
				ctx.syncToken = jsonMessage.syncToken;
			}

			if (jsonMessage.lastIssuedSeqId) {
				ctx.lastSeqId = parseInt(jsonMessage.lastIssuedSeqId);
			}

			//If it contains more than 1 delta
			for (const i in jsonMessage.deltas) {
				const delta = jsonMessage.deltas[i];
				parseDelta(defaultFuncs, api, ctx, globalCallback, { "delta": delta });
			}
		} else if (topic === "/thread_typing" || topic === "/orca_typing_notifications") {
			const typ = {
				type: "typ",
				isTyping: !!jsonMessage.state,
				from: jsonMessage.sender_fbid.toString(),
				threadID: utils.formatID((jsonMessage.thread || jsonMessage.sender_fbid).toString())
			};
			(function () { globalCallback(null, typ); })();
		} else if (topic === "/orca_presence") {
			if (!ctx.globalOptions.updatePresence) {
				for (const i in jsonMessage.list) {
					const data = jsonMessage.list[i];
					const userID = data["u"];

					const presence = {
						type: "presence",
						userID: userID.toString(),
						//Convert to ms
						timestamp: data["l"] * 1000,
						statuses: data["p"]
					};
					(function () { globalCallback(null, presence); })();
				}
			}
		}

	});

}

function parseDelta(defaultFuncs, api, ctx, globalCallback, v) {
	if (v.delta.class == "NewMessage") {
		//Not tested for pages
		if (ctx.globalOptions.pageID &&
			ctx.globalOptions.pageID != v.queue
		)
			return;

		(function resolveAttachmentUrl(i) {
			if (i == (v.delta.attachments || []).length) {
				let fmtMsg;
				try {
					fmtMsg = utils.formatDeltaMessage(v);
				} catch (err) {
					return globalCallback({
						error: "Problem parsing message object. Please open an issue at https://github.com/ntkhang03/fb-chat-api/issues.",
						detail: err,
						res: v,
						type: "parse_error"
					});
				}
				if (fmtMsg) {
					if (ctx.globalOptions.autoMarkDelivery) {
						markDelivery(ctx, api, fmtMsg.threadID, fmtMsg.messageID);
					}
				}
				return !ctx.globalOptions.selfListen &&
					(fmtMsg.senderID === ctx.i_userID || fmtMsg.senderID === ctx.userID) ?
					undefined :
					(function () { globalCallback(null, fmtMsg); })();
			} else {
				if (v.delta.attachments[i].mercury.attach_type == "photo") {
					api.resolvePhotoUrl(
						v.delta.attachments[i].fbid,
						(err, url) => {
							if (!err)
								v.delta.attachments[
									i
								].mercury.metadata.url = url;
							return resolveAttachmentUrl(i + 1);
						}
					);
				} else {
					return resolveAttachmentUrl(i + 1);
				}
			}
		})(0);
	}

	if (v.delta.class == "ClientPayload") {
		const clientPayload = utils.decodeClientPayload(
			v.delta.payload
		);

		if (clientPayload && clientPayload.deltas) {
			for (const i in clientPayload.deltas) {
				const delta = clientPayload.deltas[i];
				if (delta.deltaMessageReaction && !!ctx.globalOptions.listenEvents) {
					(function () {
						globalCallback(null, {
							type: "message_reaction",
							threadID: (delta.deltaMessageReaction.threadKey
								.threadFbId ?
								delta.deltaMessageReaction.threadKey.threadFbId : delta.deltaMessageReaction.threadKey
									.otherUserFbId).toString(),
							messageID: delta.deltaMessageReaction.messageId,
							reaction: delta.deltaMessageReaction.reaction,
							senderID: delta.deltaMessageReaction.senderId == 0 ? delta.deltaMessageReaction.userId.toString() : delta.deltaMessageReaction.senderId.toString(),
							userID: (delta.deltaMessageReaction.userId || delta.deltaMessageReaction.senderId).toString()
						});
					})();
				} else if (delta.deltaRecallMessageData && !!ctx.globalOptions.listenEvents) {
					(function () {
						globalCallback(null, {
							type: "message_unsend",
							threadID: (delta.deltaRecallMessageData.threadKey.threadFbId ?
								delta.deltaRecallMessageData.threadKey.threadFbId : delta.deltaRecallMessageData.threadKey
									.otherUserFbId).toString(),
							messageID: delta.deltaRecallMessageData.messageID,
							senderID: delta.deltaRecallMessageData.senderID.toString(),
							deletionTimestamp: delta.deltaRecallMessageData.deletionTimestamp,
							timestamp: delta.deltaRecallMessageData.timestamp
						});
					})();
				} else if (delta.deltaRemoveMessage && !!ctx.globalOptions.listenEvents) {
					(function () {
						globalCallback(null, {
							type: "message_self_delete",
							threadID: (delta.deltaRemoveMessage.threadKey.threadFbId ?
								delta.deltaRemoveMessage.threadKey.threadFbId : delta.deltaRemoveMessage.threadKey
									.otherUserFbId).toString(),
							messageID: delta.deltaRemoveMessage.messageIds.length == 1 ? delta.deltaRemoveMessage.messageIds[0] : delta.deltaRemoveMessage.messageIds,
							senderID: api.getCurrentUserID(),
							deletionTimestamp: delta.deltaRemoveMessage.deletionTimestamp,
							timestamp: delta.deltaRemoveMessage.timestamp
						});
					})();
				}
				else if (delta.deltaMessageReply) {
					//Mention block - #1
					let mdata =
						delta.deltaMessageReply.message === undefined ? [] :
							delta.deltaMessageReply.message.data === undefined ? [] :
								delta.deltaMessageReply.message.data.prng === undefined ? [] :
									JSON.parse(delta.deltaMessageReply.message.data.prng);
					let m_id = mdata.map(u => u.i);
					let m_offset = mdata.map(u => u.o);
					let m_length = mdata.map(u => u.l);

					const mentions = {};

					for (let i = 0; i < m_id.length; i++) {
						mentions[m_id[i]] = (delta.deltaMessageReply.message.body || "").substring(
							m_offset[i],
							m_offset[i] + m_length[i]
						);
					}
					//Mention block - 1#
					const callbackToReturn = {
						type: "message_reply",
						threadID: (delta.deltaMessageReply.message.messageMetadata.threadKey.threadFbId ?
							delta.deltaMessageReply.message.messageMetadata.threadKey.threadFbId : delta.deltaMessageReply.message.messageMetadata.threadKey
								.otherUserFbId).toString(),
						messageID: delta.deltaMessageReply.message.messageMetadata.messageId,
						senderID: delta.deltaMessageReply.message.messageMetadata.actorFbId.toString(),
						attachments: (delta.deltaMessageReply.message.attachments || []).map(function (att) {
							const mercury = JSON.parse(att.mercuryJSON);
							Object.assign(att, mercury);
							return att;
						}).map(att => {
							let x;
							try {
								x = utils._formatAttachment(att);
							} catch (ex) {
								x = att;
								x.error = ex;
								x.type = "unknown";
							}
							return x;
						}),
						body: delta.deltaMessageReply.message.body || "",
						isGroup: !!delta.deltaMessageReply.message.messageMetadata.threadKey.threadFbId,
						mentions: mentions,
						timestamp: delta.deltaMessageReply.message.messageMetadata.timestamp,
						participantIDs: (delta.deltaMessageReply.message.messageMetadata.cid.canonicalParticipantFbids || delta.deltaMessageReply.message.participants || []).map(e => e.toString())
					};

					if (delta.deltaMessageReply.repliedToMessage) {
						//Mention block - #2
						mdata =
							delta.deltaMessageReply.repliedToMessage === undefined ? [] :
								delta.deltaMessageReply.repliedToMessage.data === undefined ? [] :
									delta.deltaMessageReply.repliedToMessage.data.prng === undefined ? [] :
										JSON.parse(delta.deltaMessageReply.repliedToMessage.data.prng);
						m_id = mdata.map(u => u.i);
						m_offset = mdata.map(u => u.o);
						m_length = mdata.map(u => u.l);

						const rmentions = {};

						for (let i = 0; i < m_id.length; i++) {
							rmentions[m_id[i]] = (delta.deltaMessageReply.repliedToMessage.body || "").substring(
								m_offset[i],
								m_offset[i] + m_length[i]
							);
						}
						//Mention block - 2#
						callbackToReturn.messageReply = {
							threadID: (delta.deltaMessageReply.repliedToMessage.messageMetadata.threadKey.threadFbId ?
								delta.deltaMessageReply.repliedToMessage.messageMetadata.threadKey.threadFbId : delta.deltaMessageReply.repliedToMessage.messageMetadata.threadKey
									.otherUserFbId).toString(),
							messageID: delta.deltaMessageReply.repliedToMessage.messageMetadata.messageId,
							senderID: delta.deltaMessageReply.repliedToMessage.messageMetadata.actorFbId.toString(),
							attachments: delta.deltaMessageReply.repliedToMessage.attachments.map(function (att) {
								const mercury = JSON.parse(att.mercuryJSON);
								Object.assign(att, mercury);
								return att;
							}).map(att => {
								let x;
								try {
									x = utils._formatAttachment(att);
								} catch (ex) {
									x = att;
									x.error = ex;
									x.type = "unknown";
								}
								return x;
							}),
							body: delta.deltaMessageReply.repliedToMessage.body || "",
							isGroup: !!delta.deltaMessageReply.repliedToMessage.messageMetadata.threadKey.threadFbId,
							mentions: rmentions,
							timestamp: delta.deltaMessageReply.repliedToMessage.messageMetadata.timestamp
						};
					} else if (delta.deltaMessageReply.replyToMessageId) {
						return defaultFuncs
							.post("https://www.facebook.com/api/graphqlbatch/", ctx.jar, {
								"av": ctx.globalOptions.pageID,
								"queries": JSON.stringify({
									"o0": {
										//Using the same doc_id as forcedFetch
										"doc_id": "2848441488556444",
										"query_params": {
											"thread_and_message_id": {
												"thread_id": callbackToReturn.threadID,
												"message_id": delta.deltaMessageReply.replyToMessageId.id
											}
										}
									}
								})
							})
							.then(utils.parseAndCheckLogin(ctx, defaultFuncs))
							.then((resData) => {
								if (resData[resData.length - 1].error_results > 0) {
									throw resData[0].o0.errors;
								}

								if (resData[resData.length - 1].successful_results === 0) {
									throw { error: "forcedFetch: there was no successful_results", res: resData };
								}

								const fetchData = resData[0].o0.data.message;

								const mobj = {};
								for (const n in fetchData.message.ranges) {
									mobj[fetchData.message.ranges[n].entity.id] = (fetchData.message.text || "").substr(fetchData.message.ranges[n].offset, fetchData.message.ranges[n].length);
								}

								callbackToReturn.messageReply = {
									threadID: callbackToReturn.threadID,
									messageID: fetchData.message_id,
									senderID: fetchData.message_sender.id.toString(),
									attachments: fetchData.message.blob_attachment.map(att => {
										let x;
										try {
											x = utils._formatAttachment({
												blob_attachment: att
											});
										} catch (ex) {
											x = att;
											x.error = ex;
											x.type = "unknown";
										}
										return x;
									}),
									body: fetchData.message.text || "",
									isGroup: callbackToReturn.isGroup,
									mentions: mobj,
									timestamp: parseInt(fetchData.timestamp_precise)
								};
							})
							.catch((err) => {
								log.error("forcedFetch", zkErrors.formatErrorForLog(err));
							})
							.finally(function () {
								if (ctx.globalOptions.autoMarkDelivery) {
									markDelivery(ctx, api, callbackToReturn.threadID, callbackToReturn.messageID);
								}
								!ctx.globalOptions.selfListen &&
									(callbackToReturn.senderID === ctx.i_userID || callbackToReturn.senderID === ctx.userID) ?
									undefined :
									(function () { globalCallback(null, callbackToReturn); })();
							});
					} else {
						callbackToReturn.delta = delta;
					}

					if (ctx.globalOptions.autoMarkDelivery) {
						markDelivery(ctx, api, callbackToReturn.threadID, callbackToReturn.messageID);
					}

					return !ctx.globalOptions.selfListen &&
						(callbackToReturn.senderID === ctx.i_userID || callbackToReturn.senderID === ctx.userID) ?
						undefined :
						(function () { globalCallback(null, callbackToReturn); })();
				}
			}
			return;
		}
	}

	if (v.delta.class !== "NewMessage" &&
		!ctx.globalOptions.listenEvents
	)
		return;

	switch (v.delta.class) {
		case "ReadReceipt":
			var fmtMsg;
			try {
				fmtMsg = utils.formatDeltaReadReceipt(v.delta);
			}
			catch (err) {
				return globalCallback({
					error: "Problem parsing message object. Please open an issue at https://github.com/ntkhang03/fb-chat-api/issues.",
					detail: err,
					res: v.delta,
					type: "parse_error"
				});
			}
			return (function () { globalCallback(null, fmtMsg); })();
		case "AdminTextMessage":
			switch (v.delta.type) {
				case "change_thread_theme":
				case "change_thread_nickname":
				case "change_thread_icon":
				case "change_thread_quick_reaction":
				case "change_thread_admins":
				case "group_poll":
				case "joinable_group_link_mode_change":
				case "magic_words":
				case "change_thread_approval_mode":
				case "messenger_call_log":
				case "participant_joined_group_call":
					var fmtMsg;
					try {
						fmtMsg = utils.formatDeltaEvent(v.delta);
					}
					catch (err) {
						return globalCallback({
							error: "Problem parsing message object. Please open an issue at https://github.com/ntkhang03/fb-chat-api/issues.",
							detail: err,
							res: v.delta,
							type: "parse_error"
						});
					}
					return (function () { globalCallback(null, fmtMsg); })();
				default:
					return;
			}
		//For group images
		case "ForcedFetch":
			if (!v.delta.threadKey) return;
			var mid = v.delta.messageId;
			var tid = v.delta.threadKey.threadFbId;
			if (mid && tid) {
				const form = {
					"av": ctx.globalOptions.pageID,
					"queries": JSON.stringify({
						"o0": {
							//This doc_id is valid as of March 25, 2020
							"doc_id": "2848441488556444",
							"query_params": {
								"thread_and_message_id": {
									"thread_id": tid.toString(),
									"message_id": mid
								}
							}
						}
					})
				};

				defaultFuncs
					.post("https://www.facebook.com/api/graphqlbatch/", ctx.jar, form)
					.then(utils.parseAndCheckLogin(ctx, defaultFuncs))
					.then((resData) => {
						if (resData[resData.length - 1].error_results > 0) {
							throw resData[0].o0.errors;
						}

						if (resData[resData.length - 1].successful_results === 0) {
							throw { error: "forcedFetch: there was no successful_results", res: resData };
						}

						const fetchData = resData[0].o0.data.message;

						if (utils.getType(fetchData) == "Object") {
							log.info("forcedFetch", fetchData);
							switch (fetchData.__typename) {
								case "ThreadImageMessage":
									(!ctx.globalOptions.selfListenEvent && (fetchData.message_sender.id.toString() === ctx.i_userID || fetchData.message_sender.id.toString() === ctx.userID)) || !ctx.loggedIn ?
										undefined :
										(function () {
											globalCallback(null, {
												type: "event",
												threadID: utils.formatID(tid.toString()),
												messageID: fetchData.message_id,
												logMessageType: "log:thread-image",
												logMessageData: {
													attachmentID: fetchData.image_with_metadata && fetchData.image_with_metadata.legacy_attachment_id,
													width: fetchData.image_with_metadata && fetchData.image_with_metadata.original_dimensions.x,
													height: fetchData.image_with_metadata && fetchData.image_with_metadata.original_dimensions.y,
													url: fetchData.image_with_metadata && fetchData.image_with_metadata.preview.uri
												},
												logMessageBody: fetchData.snippet,
												timestamp: fetchData.timestamp_precise,
												author: fetchData.message_sender.id
											});
										})();
									break;
								case "UserMessage":
									log.info("ff-Return", {
										type: "message",
										senderID: utils.formatID(fetchData.message_sender.id),
										body: fetchData.message.text || "",
										threadID: utils.formatID(tid.toString()),
										messageID: fetchData.message_id,
										attachments: [{
											type: "share",
											ID: fetchData.extensible_attachment.legacy_attachment_id,
											url: fetchData.extensible_attachment.story_attachment.url,

											title: fetchData.extensible_attachment.story_attachment.title_with_entities.text,
											description: fetchData.extensible_attachment.story_attachment.description.text,
											source: fetchData.extensible_attachment.story_attachment.source,

											image: ((fetchData.extensible_attachment.story_attachment.media || {}).image || {}).uri,
											width: ((fetchData.extensible_attachment.story_attachment.media || {}).image || {}).width,
											height: ((fetchData.extensible_attachment.story_attachment.media || {}).image || {}).height,
											playable: (fetchData.extensible_attachment.story_attachment.media || {}).is_playable || false,
											duration: (fetchData.extensible_attachment.story_attachment.media || {}).playable_duration_in_ms || 0,

											subattachments: fetchData.extensible_attachment.subattachments,
											properties: fetchData.extensible_attachment.story_attachment.properties
										}],
										mentions: {},
										timestamp: parseInt(fetchData.timestamp_precise),
										participantIDs: (fetchData.participants || (fetchData.messageMetadata ? fetchData.messageMetadata.cid ? fetchData.messageMetadata.cid.canonicalParticipantFbids : fetchData.messageMetadata.participantIds : []) || []),
										isGroup: (fetchData.message_sender.id != tid.toString())
									});
									globalCallback(null, {
										type: "message",
										senderID: utils.formatID(fetchData.message_sender.id),
										body: fetchData.message.text || "",
										threadID: utils.formatID(tid.toString()),
										messageID: fetchData.message_id,
										attachments: [{
											type: "share",
											ID: fetchData.extensible_attachment.legacy_attachment_id,
											url: fetchData.extensible_attachment.story_attachment.url,

											title: fetchData.extensible_attachment.story_attachment.title_with_entities.text,
											description: fetchData.extensible_attachment.story_attachment.description.text,
											source: fetchData.extensible_attachment.story_attachment.source,

											image: ((fetchData.extensible_attachment.story_attachment.media || {}).image || {}).uri,
											width: ((fetchData.extensible_attachment.story_attachment.media || {}).image || {}).width,
											height: ((fetchData.extensible_attachment.story_attachment.media || {}).image || {}).height,
											playable: (fetchData.extensible_attachment.story_attachment.media || {}).is_playable || false,
											duration: (fetchData.extensible_attachment.story_attachment.media || {}).playable_duration_in_ms || 0,

											subattachments: fetchData.extensible_attachment.subattachments,
											properties: fetchData.extensible_attachment.story_attachment.properties
										}],
										mentions: {},
										timestamp: parseInt(fetchData.timestamp_precise),
										participantIDs: (fetchData.participants || (fetchData.messageMetadata ? fetchData.messageMetadata.cid ? fetchData.messageMetadata.cid.canonicalParticipantFbids : fetchData.messageMetadata.participantIds : []) || []),
										isGroup: (fetchData.message_sender.id != tid.toString())
									});
							}
						} else {
							log.error("forcedFetch", "unexpected fetch payload shape");
						}
					})
					.catch((err) => {
						log.error("forcedFetch", zkErrors.formatErrorForLog(err));
					});
			}
			break;
		case "ThreadName":
		case "ParticipantsAddedToGroupThread":
		case "ParticipantLeftGroupThread":
		case "ApprovalQueue":
			var formattedEvent;
			try {
				formattedEvent = utils.formatDeltaEvent(v.delta);
			} catch (err) {
				return globalCallback({
					error: "Problem parsing message object. Please open an issue at https://github.com/ntkhang03/fb-chat-api/issues.",
					detail: err,
					res: v.delta,
					type: "parse_error"
				});
			}
			return (!ctx.globalOptions.selfListenEvent && (formattedEvent.author.toString() === ctx.i_userID || formattedEvent.author.toString() === ctx.userID)) || !ctx.loggedIn ?
				undefined :
				(function () { globalCallback(null, formattedEvent); })();
	}
}

function markDelivery(ctx, api, threadID, messageID) {
	if (threadID && messageID) {
		api.markAsDelivered(threadID, messageID, (err) => {
			if (err) {
				log.error("markAsDelivered", zkErrors.formatErrorForLog(err));
			} else {
				if (ctx.globalOptions.autoMarkRead) {
					api.markAsRead(threadID, (err) => {
						if (err) {
							log.error("markAsDelivered", zkErrors.formatErrorForLog(err));
						}
					});
				}
			}
		});
	}
}

// function getSeqId(defaultFuncs, api, ctx, globalCallback) {
// 	const jar = ctx.jar;
// 	utils
// 		.get('https://www.facebook.com/', jar, null, ctx.globalOptions, { noRef: true })
// 		.then(utils.saveCookies(jar))
// 		.then(function (resData) {
// 			const html = resData.body;
// 			const oldFBMQTTMatch = html.match(/irisSeqID:"(.+?)",appID:219994525426954,endpoint:"(.+?)"/);
// 			let mqttEndpoint = null;
// 			let region = null;
// 			let irisSeqID = null;
// 			let noMqttData = null;

// 			if (oldFBMQTTMatch) {
// 				irisSeqID = oldFBMQTTMatch[1];
// 				mqttEndpoint = oldFBMQTTMatch[2];
// 				region = new URL(mqttEndpoint).searchParams.get("region").toUpperCase();
// 				log.info("login", `Got this account's message region: ${region}`);
// 			} else {
// 				const newFBMQTTMatch = html.match(/{"app_id":"219994525426954","endpoint":"(.+?)","iris_seq_id":"(.+?)"}/);
// 				if (newFBMQTTMatch) {
// 					irisSeqID = newFBMQTTMatch[2];
// 					mqttEndpoint = newFBMQTTMatch[1].replace(/\\\//g, "/");
// 					region = new URL(mqttEndpoint).searchParams.get("region").toUpperCase();
// 					log.info("login", `Got this account's message region: ${region}`);
// 				} else {
// 					const legacyFBMQTTMatch = html.match(/(\["MqttWebConfig",\[\],{fbid:")(.+?)(",appID:219994525426954,endpoint:")(.+?)(",pollingEndpoint:")(.+?)(3790])/);
// 					if (legacyFBMQTTMatch) {
// 						mqttEndpoint = legacyFBMQTTMatch[4];
// 						region = new URL(mqttEndpoint).searchParams.get("region").toUpperCase();
// 						log.warn("login", `Cannot get sequence ID with new RegExp. Fallback to old RegExp (without seqID)...`);
// 						log.info("login", `Got this account's message region: ${region}`);
// 						log.info("login", `[Unused] Polling endpoint: ${legacyFBMQTTMatch[6]}`);
// 					} else {
// 						log.warn("login", "Cannot get MQTT region & sequence ID.");
// 						noMqttData = html;
// 					}
// 				}
// 			}

// 			ctx.lastSeqId = irisSeqID;
// 			ctx.mqttEndpoint = mqttEndpoint;
// 			ctx.region = region;
// 			if (noMqttData) {
// 				api["htmlData"] = noMqttData;
// 			}

// 			listenMqtt(defaultFuncs, api, ctx, globalCallback);
// 		})
// 		.catch(function (err) {
// 			log.error("getSeqId", err);
// 		});
// }

// ZK v2.3.4: probe form builder at module scope so offline tests can
// pin the doc_id/params Facebook currently expects (verified against
// the former nx engine 7.7.0's getSeqID: same doc_id — ours was not stale).
const SEQID_DOC_ID = "3336396659757871";

function buildSeqIdProbeForm(ctxLike) {
	const form = {
		"av": (ctxLike.globalOptions && ctxLike.globalOptions.pageID) || ctxLike.userID,
		"queries": JSON.stringify({
			"o0": {
				"doc_id": SEQID_DOC_ID,
				"query_params": {
					"limit": 1,
					"before": null,
					"tags": ["INBOX", "PENDING", "OTHER"],
					"includeDeliveryReceipts": false,
					"includeSeqID": true
				}
			}
		})
	};
	if (ctxLike.fb_dtsg) form.fb_dtsg = ctxLike.fb_dtsg;
	if (ctxLike.ttstamp) form.jazoest = ctxLike.ttstamp;
	return form;
}

function probeHttpStatus(err) {
	if (!err || typeof err !== "object") return 0;
	const candidates = [
		err.statusCode,
		err.status,
		err.response && err.response.status,
		err.res && err.res.statusCode,
		err.res && err.res.status
	];
	for (const c of candidates)
		if (typeof c === "number" && Number.isFinite(c)) return c;
	return 0;
}

module.exports = function (defaultFuncs, api, ctx) {
	let globalCallback = identity;

	// ZK v2.3.1: single implementation of the messaging-session probe
	// (the same GraphQL batch getSeqId has always used). Resolves with
	// the sync_sequence_id when Facebook accepts the session for
	// messaging; rejects with the raw Facebook error otherwise.
	// Used by getSeqId below and by api.zkVerifyMessagingSession so the
	// post-login verification in bot/login/login.js tests exactly the
	// call that failed live (1357004 "Not logged in").
	//
	// ZK v2.3.4 audit vs the former nx engine 7.7.0 (reference only): the doc_id
	// 3336396659757871 is the SAME one current maintained FCA uses —
	// not stale. Two probe-form gaps fixed here: `av` fell back to
	// nothing for user accounts (pageID unset) and fb_dtsg relied
	// solely on makeDefaults, whose homepage extraction missed the
	// current DTSGInitData markup (fixed in utils.extractFbDtsg).
	// The probe now sets av explicitly, carries fb_dtsg/jazoest when
	// known, and logs safe diagnostics (HTTP status, Facebook error
	// code, class, dtsg found yes/no — never token values).
	function logProbeDiagnostic(err) {
		const classified = zkErrors.classifyError(err);
		log.error("getSeqId", `probe diagnostic: httpStatus=${probeHttpStatus(err)} fbCode=${classified.code == null ? "none" : classified.code} class=${classified.class} dtsgFound=${ctx.fb_dtsg ? "yes" : "no"} (ZK Bot)`);
		// ZK v2.3.5: httpStatus=0 meant the probe request itself threw
		// (or the parsed payload carried no status) — log WHY: error
		// class/name/scrubbed message + page markers, never bodies.
		log.error("getSeqId", zkForensics.formatProbeLine({
			phase: "error",
			status: probeHttpStatus(err),
			error: err,
			dtsgFound: Boolean(ctx.fb_dtsg),
			fbCode: classified.code == null ? "none" : classified.code,
			errorClass: classified.class
		}));
		return classified;
	}

	function fetchSeqId() {
		const probeForm = buildSeqIdProbeForm(ctx);
		// ZK v2.3.5: keep the RAW response so the probe outcome is
		// loggable (HTTP status, final pathname, login/checkpoint
		// markers) instead of collapsing to httpStatus=0 after
		// parseAndCheckLogin throws the status away.
		return defaultFuncs
			.post("https://www.facebook.com/api/graphqlbatch/", ctx.jar, probeForm)
			.then((rawRes) => {
				const rawBody = rawRes && typeof rawRes.body === "string" ? rawRes.body : "";
				const finalUrl = (rawRes && rawRes.request && rawRes.request.uri && rawRes.request.uri.href)
					|| "https://www.facebook.com/api/graphqlbatch/";
				log.info("getSeqId", zkForensics.formatProbeLine({
					phase: "response",
					status: (rawRes && rawRes.statusCode) || 0,
					finalUrl,
					html: rawBody,
					dtsgFound: Boolean(ctx.fb_dtsg)
				}));
				return utils.parseAndCheckLogin(ctx, defaultFuncs)(rawRes);
			})
			.then((resData) => {
				if (utils.getType(resData) != "Array") throw { error: "Not logged in", res: resData };
				if (resData && resData[resData.length - 1].error_results > 0) throw resData[0].o0.errors;
				if (resData[resData.length - 1].successful_results === 0) throw { error: "getSeqId: there was no successful_results", res: resData };
				const seqId = resData[0].o0.data.viewer.message_threads.sync_sequence_id;
				if (seqId) return seqId;
				throw { error: "getSeqId: no sync_sequence_id found.", res: resData };
			});
	}

	// ZK v2.3.1: post-login session verification. FCA login can succeed
	// (BOT ID issued, fbstate refreshed) while Facebook still refuses
	// the session for messaging from the host IP (login alert /
	// checkpoint). login.js calls this before declaring the bot
	// started; an auth/checkpoint failure routes to re-login recovery
	// instead of a false "started successfully" state with a dead
	// listener. Callback style (err, { seqId }) or Promise.
	api.zkVerifyMessagingSession = function (callback) {
		const promise = fetchSeqId()
			.then((seqId) => {
				ctx.lastSeqId = seqId;
				zkErrors.setSessionState("live", null);
				return { seqId };
			})
			.catch((err) => {
				// ZK v2.3.4: safe probe diagnostic (status/code/class/
				// dtsg-found) so a 1357004 caused by a missing fb_dtsg
				// is distinguishable from a truly refused session.
				const classified = logProbeDiagnostic(err);
				if (classified.class === "auth" || classified.class === "checkpoint") {
					ctx.loggedIn = false;
					zkErrors.setSessionState("dead", classified.class);
				}
				throw {
					error: classified.message,
					zkErrorClass: classified.class,
					zkSessionDead: classified.class === "auth" || classified.class === "checkpoint",
					code: classified.code
				};
			});
		if (typeof callback === "function") {
			promise.then(
				(result) => callback(null, result),
				(err) => callback(err)
			);
			return undefined;
		}
		return promise;
	};

	// ZK v2.3.1: one session-dead notification per episode, in the shape
	// bot/login/login.js recovery listens for. Stops any live MQTT
	// client first so a half-dead listener cannot linger.
	function notifySessionDead(errorClass) {
		if (ctx.mqttClient) {
			const client = ctx.mqttClient;
			ctx.mqttClient = undefined;
			try {
				client.end(true);
			} catch (_) {}
		}
		if (ctx.zkDeadNotified) return;
		ctx.zkDeadNotified = true;
		globalCallback({
			type: "account_inactive",
			error: "Not logged in",
			zkErrorClass: errorClass || "auth",
			zkSessionDead: true
		}, null);
	}

	getSeqId = function getSeqId() {
		ctx.t_mqttCalled = false;
		fetchSeqId()
			.then((seqId) => {
				ctx.lastSeqId = seqId;
				zkErrors.setSessionState("live", null);
				listenMqtt(defaultFuncs, api, ctx, globalCallback);
			})
			.catch((err) => {
				const classified = logProbeDiagnostic(err);
				log.error("getSeqId", zkErrors.formatErrorForLog(err));
				if (classified.class === "auth" || classified.class === "checkpoint") {
					// ZK v2.3.1: session not accepted for messaging.
					// Retrying getSeqId with the same session cannot fix
					// this (and with autoReconnect off the old code
					// surfaced a raw GraphQL errors array that login.js
					// did not recognise — no recovery ever ran). Stop
					// the dead listener and hand over to the re-login
					// recovery in bot/login/login.js.
					ctx.loggedIn = false;
					zkErrors.setSessionState("dead", classified.class);
					log.error("getSeqId", `Session not accepted by Facebook [${classified.class}] — stopping listener, re-login recovery required`);
					if (!ctx.zkListenStopping) notifySessionDead(classified.class);
					return;
				}
				// ZK hardening: transient (network/unknown) getSeqId failures
				// retry through the same backoff controller instead of
				// killing the listener. Auth/checkpoint failures never reach
				// here — they take the session-dead path above (v2.3.1).
				if (ctx.globalOptions.autoReconnect && !ctx.zkListenStopping) {
					const reconnect = getReconnectController(ctx);
					ctx.zkNotifyDead = function (errorClass) {
						if (ctx.zkDeadNotified) return;
						ctx.zkDeadNotified = true;
						globalCallback({
							type: "account_inactive",
							error: "Not logged in",
							zkErrorClass: errorClass || classified.class,
							zkSessionDead: true
						}, null);
					};
					const scheduled = reconnect.schedule(function () {
						if (ctx.zkListenStopping) return;
						const state = reconnect.getState();
						if (state.dead) {
							utils.checkLiveCookie(ctx, defaultFuncs)
								.then(() => {
									if (ctx.zkListenStopping) return;
									ctx.zkDeadNotified = false;
									getSeqId();
								})
								.catch(() => {
									if (ctx.zkListenStopping) return;
									// still dead — re-arm via a fresh schedule
									reconnect.schedule(function () {
										if (!ctx.zkListenStopping) getSeqId();
									}, classified.class);
								});
						} else {
							getSeqId();
						}
					}, classified.class);
					// A retry is armed (or already pending) — do not also
					// surface the error, or upstream may start a second listener.
					if (scheduled.scheduled || reconnect.getState().timerPending) return;
				}
				return globalCallback(err);
			});
	};

	return function (callback) {
		class MessageEmitter extends EventEmitter {
			stopListening(callback) {

				callback = callback || (() => { });
				globalCallback = identity;
				// ZK hardening: block any pending/future reconnect, invalidate
				// the current client's handlers, and always invoke callback
				// (previously it never fired when there was no mqttClient).
				ctx.zkListenStopping = true;
				ctx.zkMqttGeneration = (ctx.zkMqttGeneration || 0) + 1;
				if (ctx.zkReconnect) ctx.zkReconnect.stop();
				if (ctx.mqttClient) {
					const client = ctx.mqttClient;
					try {
						client.unsubscribe("/webrtc");
						client.unsubscribe("/rtc_multi");
						client.unsubscribe("/onevc");
						client.publish("/browser_close", "{}");
					} catch (_) {}
					try {
						client.end(false, function (...data) {
							callback(data);
							if (ctx.mqttClient === client) ctx.mqttClient = undefined;
						});
					} catch (_) {
						ctx.mqttClient = undefined;
						callback([]);
					}
				} else {
					callback([]);
				}
			}

			async stopListeningAsync() {
				return new Promise((resolve) => {
					this.stopListening(resolve);
				});
			}
		}

		const msgEmitter = new MessageEmitter();
		globalCallback = (callback || function (error, message) {
			if (error) {
				return msgEmitter.emit("error", error);
			}
			msgEmitter.emit("message", message);
		});

		// Reset some stuff
		if (!ctx.firstListen)
			ctx.lastSeqId = null;
		ctx.syncToken = undefined;
		ctx.t_mqttCalled = false;
		// ZK hardening: a fresh listen() call re-arms the reconnect
		// controller and clears any previous session-dead episode.
		ctx.zkListenStopping = false;
		ctx.zkDeadNotified = false;
		getReconnectController(ctx).resume();
		getReconnectController(ctx).reset();

		form = {
			"av": ctx.globalOptions.pageID,
			"queries": JSON.stringify({
				"o0": {
					"doc_id": "3336396659757871",
					"query_params": {
						"limit": 1,
						"before": null,
						"tags": ["INBOX"],
						"includeDeliveryReceipts": false,
						"includeSeqID": true
					}
				}
			})
		};

		if (!ctx.firstListen || !ctx.lastSeqId) {
			getSeqId(defaultFuncs, api, ctx, globalCallback);
		} else {
			listenMqtt(defaultFuncs, api, ctx, globalCallback);
		}

		api.stopListening = msgEmitter.stopListening;
		api.stopListeningAsync = msgEmitter.stopListeningAsync;
		return msgEmitter;
	};
};

// ZK hardening: exposed for offline mock tests only; not part of the
// public api.* surface and unused by GoatBot at runtime.
module.exports._zk = { createReconnectController, getReconnectController, buildSeqIdProbeForm, probeHttpStatus, SEQID_DOC_ID };
