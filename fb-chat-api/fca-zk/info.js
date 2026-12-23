"use strict";

/**
 * FCA ZK engine — user & thread info (original ZK code, Part A)
 *
 * Implements the GoatBot-facing read surface: getUserInfo,
 * getThreadList, getThreadInfo, getThreadHistory (v2.9.37),
 * getEmojiUrl, resolvePhotoUrl.
 * Every method supports callback/promise duality. Non-auth failures
 * degrade to placeholders / minimal shapes instead of crashing the
 * bot; auth and checkpoint failures always surface classified so
 * ZK recovery can act.
 */

const { createHttpClient, buildCommonForm } = require("./http");
const { createGraphql, findFirstValue } = require("./graphql");

let zkErrors = null;
try {
	zkErrors = require("../src/zkErrors");
} catch (_) {
	zkErrors = null;
}

const USER_INFO_URL = "https://www.facebook.com/chat/user_info/";
const THREAD_INFO_DOC_ID = "1849319283407383";
// ZK v2.9.37: thread-history batch doc (the long-lived
// message_thread document both legacy engines ride; it still
// answers on the nx engine live). Env-overridable so a rotated
// doc can be swapped without a code change.
const THREAD_HISTORY_DOC_ID = "1498317363570230";
const PHOTO_PAGE_URL = "https://www.facebook.com/photo/?fbid=";
// v2.9.90 anti-checkpoint hardening: shrink the GraphQL
// surface. User/thread info is cached 30 minutes per id and
// the thread list refreshes at most every 10 minutes per
// (limit, tags, before) key — repeated info reads during a
// busy minute no longer re-hit Facebook each time. Only real
// results are cached (placeholders/minimal fallbacks from
// transient failures stay uncached so the next call retries).
const INFO_CACHE_TTL_MS = 30 * 60 * 1000;
const THREAD_LIST_REFRESH_MS = 10 * 60 * 1000;

function classify(err) {
	if (zkErrors && typeof zkErrors.classifyError === "function") {
		try {
			return zkErrors.classifyError(err);
		} catch (_) {
			/* fall through */
		}
	}
	return { class: "unknown", message: "Unexpected error", code: null, statusCode: null };
}

function isSessionDead(err) {
	if (!err) return false;
	if (err.zkErrorClass === "auth" || err.zkErrorClass === "checkpoint") return true;
	const cls = classify(err).class;
	return cls === "auth" || cls === "checkpoint";
}

function classifiedError(message, zkErrorClass, details = {}) {
	const err = new Error(message);
	err.error = message;
	err.zkErrorClass = zkErrorClass || "unknown";
	err.zkSessionDead = err.zkErrorClass === "auth" || err.zkErrorClass === "checkpoint";
	err.code = details.code != null ? details.code : null;
	err.statusCode = details.statusCode != null ? details.statusCode : null;
	err.status = err.statusCode;
	return err;
}

/** Attach an optional node-style callback to a promise; returns it. */
function withCallback(promise, callback) {
	if (typeof callback === "function") {
		promise.then((value) => callback(null, value), (err) => callback(err));
	}
	return promise;
}

function mapGender(raw) {
	if (raw == null || raw === "") return "unknown";
	if (typeof raw === "number") {
		if (raw === 1) return "female";
		if (raw === 2) return "male";
		return "unknown";
	}
	const str = String(raw).trim();
	if (/^\d+$/.test(str)) {
		if (str === "1") return "female";
		if (str === "2") return "male";
		return "unknown";
	}
	// preserve a meaningful raw string (e.g. "FEMALE", "female")
	return str;
}

function pictureUrl(value) {
	if (!value) return null;
	if (typeof value === "string") return value;
	if (typeof value === "object") return value.uri || value.url || value.src || null;
	return null;
}

function normalizeType(raw) {
	if (!raw) return "User";
	const str = String(raw);
	return str.charAt(0).toUpperCase() + str.slice(1);
}

function normalizeUser(profile, fallbackId) {
	const p = profile && typeof profile === "object" ? profile : {};
	const id = String(p.id || p.fbid || p.user_id || p.uid || fallbackId || "");
	const firstName = p.firstName || p.first_name || p.first_name_text || null;
	const lastName = p.lastName || p.last_name || null;
	const name = p.name || p.full_name || p.fullName
		|| [firstName, lastName].filter(Boolean).join(" ")
		|| "Facebook User";
	const profilePicture = pictureUrl(
		p.profilePicture || p.profile_picture || p.profile_picture_url
		|| p.picture || p.thumbSrc || p.thumb_src || p.avatar || p.image
	);
	const thumbSrc = pictureUrl(p.thumbSrc || p.thumb_src) || profilePicture;
	const vanity = p.vanity || p.username || p.user_name || null;
	return {
		id,
		name,
		firstName: firstName || String(name).split(" ")[0] || name,
		gender: mapGender(p.gender != null ? p.gender : (p.gender_code != null ? p.gender_code : p.sex)),
		vanity,
		username: vanity,
		profilePicture,
		thumbSrc,
		type: normalizeType(p.type || p.__typename || p.profile_type),
		isFriend: Boolean(p.isFriend || p.is_friend || p.friend_status === "FRIENDS" || p.friendStatus === "FRIENDS"),
		isBirthday: Boolean(p.isBirthday || p.is_birthday || p.isBirthdayToday || p.is_birthday_today)
	};
}

function placeholderUser(id) {
	return {
		id: String(id),
		name: "Facebook User",
		firstName: "Facebook",
		gender: "unknown",
		vanity: null,
		username: null,
		profilePicture: null,
		thumbSrc: null,
		type: "User",
		isFriend: false,
		isBirthday: false
	};
}

function toMillis(value) {
	if (value == null || value === "") return 0;
	const n = Number(value);
	if (Number.isFinite(n) && n > 0) return n < 1e12 ? Math.round(n * 1000) : Math.round(n);
	const parsed = Date.parse(String(value));
	return Number.isNaN(parsed) ? 0 : parsed;
}

function unwrapNode(item) {
	if (!item || typeof item !== "object") return item;
	if (item.node && typeof item.node === "object") return item.node;
	if (item.messaging_actor && typeof item.messaging_actor === "object") return item.messaging_actor;
	if (item.participant && typeof item.participant === "object") return item.participant;
	if (item.actor && typeof item.actor === "object") return item.actor;
	if (item.user && typeof item.user === "object") return item.user;
	return item;
}

function edgesToArray(container) {
	if (!container) return [];
	if (Array.isArray(container)) return container.map(unwrapNode);
	if (Array.isArray(container.edges)) return container.edges.map(unwrapNode);
	if (Array.isArray(container.nodes)) return container.nodes.map(unwrapNode);
	if (Array.isArray(container.data)) return container.data.map(unwrapNode);
	return [];
}

// ---------- thread history formatting (v2.9.37) ----------

function historyUri(node) {
	return node && typeof node === "object" && node.uri ? String(node.uri) : null;
}

function formatHistoryAttachment(att) {
	if (!att || typeof att !== "object") return null;
	const type = String(att.__typename || "");
	const legacyId = att.legacy_attachment_id != null ? String(att.legacy_attachment_id) : null;
	switch (type) {
		case "MessageImage":
			return {
				type: "photo",
				ID: legacyId,
				filename: att.filename || null,
				url: historyUri(att.large_preview) || historyUri(att.preview),
				previewUrl: historyUri(att.preview),
				thumbnailUrl: historyUri(att.thumbnail),
				width: att.large_preview ? att.large_preview.width : null,
				height: att.large_preview ? att.large_preview.height : null
			};
		case "MessageAnimatedImage":
			return {
				type: "animated_image",
				ID: legacyId,
				filename: att.filename || null,
				url: historyUri(att.animated_image),
				animatedWebpUrl: historyUri(att.animated_image),
				animatedGifUrl: historyUri(att.animated_image),
				previewUrl: historyUri(att.preview_image),
				width: att.animated_image ? att.animated_image.width : null,
				height: att.animated_image ? att.animated_image.height : null
			};
		case "MessageVideo":
			return {
				type: "video",
				ID: legacyId,
				filename: att.filename || null,
				url: att.playable_url || null,
				previewUrl: historyUri(att.large_image),
				duration: att.playable_duration_in_ms != null ? att.playable_duration_in_ms : null,
				width: att.original_dimensions ? att.original_dimensions.x : null,
				height: att.original_dimensions ? att.original_dimensions.y : null
			};
		case "MessageAudio":
			return {
				type: "audio",
				ID: att.url_shimhash != null ? String(att.url_shimhash) : legacyId,
				filename: att.filename || null,
				url: att.playable_url || null,
				duration: att.playable_duration_in_ms != null ? att.playable_duration_in_ms : null,
				isVoiceMail: Boolean(att.is_voicemail)
			};
		case "MessageFile":
			return {
				type: "file",
				ID: att.message_file_fbid != null ? String(att.message_file_fbid) : legacyId,
				filename: att.filename || null,
				url: att.url || null,
				contentType: att.content_type || null
			};
		default:
			// Unknown blob kinds still prove a renderable
			// attachment exists; keep the id + any URL.
			return {
				type: "unknown",
				ID: legacyId,
				url: att.url || historyUri(att.preview) || null
			};
	}
}

function formatHistoryExtensible(att) {
	if (!att || typeof att !== "object") return null;
	const legacyId = att.legacy_attachment_id != null ? String(att.legacy_attachment_id) : null;
	const story = att.story_attachment && typeof att.story_attachment === "object" ? att.story_attachment : null;
	if (story) {
		const media = story.media && typeof story.media === "object" ? story.media : null;
		const mediaNode = media ? (media.animated_image || media.image || null) : null;
		return {
			type: "share",
			ID: legacyId,
			url: story.url || null,
			title: story.title_with_entities ? story.title_with_entities.text : null,
			description: story.description ? story.description.text : null,
			image: historyUri(mediaNode),
			previewUrl: historyUri(mediaNode)
		};
	}
	return { type: "share", ID: legacyId, url: att.url || null };
}

// v3.0.0: forwarded-marker readers for history messages.
// true/false only when a field actually says so; null =
// the surface did not expose it.
function forwardedFlagOf(d) {
	if (!d || typeof d !== "object") return null;
	for (const key of ["is_forwarded", "isForwarded", "forwarded"]) {
		if (typeof d[key] === "boolean") return d[key];
		if (d[key] === 1 || d[key] === "1" || d[key] === "true") return true;
		if (d[key] === 0 || d[key] === "0" || d[key] === "false") return false;
	}
	for (const key of ["forwarded_message", "forwardedMessage", "message_forwarding", "forward_info", "forwarded_from"]) {
		if (d[key] != null && d[key] !== false && d[key] !== "") return true;
	}
	return null;
}

function forwardScoreOf(d) {
	if (!d || typeof d !== "object") return null;
	for (const key of ["forward_score", "forwardScore", "forward_count", "forwardCount"]) {
		const n = Number(d[key]);
		if (Number.isFinite(n)) return n;
	}
	return null;
}

function formatHistoryMessage(d, threadID, isGroup) {
	if (!d || typeof d !== "object") return null;
	const messageID = d.message_id != null ? String(d.message_id) : null;
	const senderID = d.message_sender && d.message_sender.id != null ? String(d.message_sender.id) : null;
	const timestamp = d.timestamp_precise != null ? d.timestamp_precise : null;
	const typename = String(d.__typename || "");
	if (typename === "UserMessage") {
		let attachments = [];
		if (d.sticker && typeof d.sticker === "object") {
			attachments = [{
				type: "sticker",
				ID: d.sticker.id != null ? String(d.sticker.id) : null,
				stickerID: d.sticker.id != null ? String(d.sticker.id) : null,
				url: d.sticker.url || null,
				packID: d.sticker.pack && d.sticker.pack.id != null ? String(d.sticker.pack.id) : null,
				width: d.sticker.width != null ? d.sticker.width : null,
				height: d.sticker.height != null ? d.sticker.height : null
			}];
		} else if (Array.isArray(d.blob_attachments) && d.blob_attachments.length) {
			attachments = d.blob_attachments.map(formatHistoryAttachment).filter(Boolean);
		} else if (d.extensible_attachment) {
			const ext = formatHistoryExtensible(d.extensible_attachment);
			if (ext) attachments = [ext];
		}
		const mentions = {};
		const text = d.message && typeof d.message.text === "string" ? d.message.text : "";
		if (d.message && Array.isArray(d.message.ranges)) {
			for (const r of d.message.ranges) {
				if (r && r.entity && r.entity.id != null) {
					mentions[String(r.entity.id)] = text.substr(r.offset || 0, r.length || 0);
				}
			}
		}
		return {
			type: "message",
			messageID,
			threadID,
			senderID,
			body: text,
			attachments,
			mentions,
			timestamp,
			isGroup,
			isUnread: Boolean(d.unread),
			// v3.0.0 native forward evidence: forwarded
			// copies carry a forwarded marker server-side
			// (LS IsForwarded / ForwardScore). GraphQL
			// history field names vary by surface, so read
			// tolerantly; absent everywhere = null (unknown),
			// never a fabricated false.
			isForwarded: forwardedFlagOf(d),
			forwardScore: forwardScoreOf(d)
		};
	}
	const base = { type: "event", messageID, threadID, senderID, timestamp, isGroup };
	switch (typename) {
		case "ThreadNameMessage":
			return { ...base, logMessageType: "log:thread-name", logMessageData: { name: d.thread_name || null } };
		case "ThreadImageMessage":
			return {
				...base,
				logMessageType: "log:thread-icon",
				logMessageData: { thread_icon: d.image_with_metadata ? historyUri(d.image_with_metadata.preview) : null }
			};
		case "ParticipantsAddedMessage":
			return {
				...base,
				logMessageType: "log:subscribe",
				logMessageData: {
					addedParticipants: (Array.isArray(d.participants_added) ? d.participants_added : [])
						.map((p) => ({ userFbId: p && p.id != null ? String(p.id) : null }))
				}
			};
		case "ParticipantLeftMessage":
			return {
				...base,
				logMessageType: "log:unsubscribe",
				logMessageData: {
					leftParticipantFbId: (Array.isArray(d.participants_removed) ? d.participants_removed : [])
						.map((p) => (p && p.id != null ? String(p.id) : null))
				}
			};
		default:
			return { ...base, logMessageType: "other", logMessageData: {} };
	}
}

/**
 * Normalize a graphqlbatch thread-history response into the
 * GoatBot message array. Throws a classified unknown error when
 * the payload carries no message_thread (doc rotated / thread
 * gone) so verify callers treat history as unavailable.
 */
function formatThreadHistory(parsed, fallbackThreadID) {
	const first = Array.isArray(parsed) ? parsed[0] : parsed;
	const o0 = first && typeof first === "object" ? (first.o0 || first) : null;
	const data = o0 && typeof o0 === "object" ? o0.data : null;
	const messageThread = data && typeof data === "object" ? data.message_thread : null;
	if (!messageThread || typeof messageThread !== "object") {
		throw classifiedError("Thread history unavailable in GraphQL response", "unknown", {
			code: "ZK_HISTORY_UNAVAILABLE"
		});
	}
	const key = messageThread.thread_key && typeof messageThread.thread_key === "object"
		? messageThread.thread_key
		: {};
	const threadID = key.thread_fbid != null
		? String(key.thread_fbid)
		: key.other_user_id != null
			? String(key.other_user_id)
			: String(fallbackThreadID || "");
	const isGroup = messageThread.thread_type === "GROUP";
	const nodes = messageThread.messages && Array.isArray(messageThread.messages.nodes)
		? messageThread.messages.nodes
		: edgesToArray(messageThread.messages);
	const out = [];
	for (const d of nodes) {
		const formatted = formatHistoryMessage(d, threadID, isGroup);
		if (formatted) out.push(formatted);
	}
	return out;
}

function extractParticipants(thread) {
	let raw = [];
	raw = raw.concat(edgesToArray(thread.all_participants));
	raw = raw.concat(edgesToArray(thread.participants));
	raw = raw.concat(edgesToArray(thread.participant_list));
	const seen = new Set();
	const participants = [];
	for (const item of raw) {
		const p = unwrapNode(item);
		if (!p || typeof p !== "object") continue;
		const id = p.id || p.fbid || p.user_id || p.uid;
		if (id == null || id === "") continue;
		const idStr = String(id);
		if (seen.has(idStr)) continue;
		seen.add(idStr);
		participants.push({
			id: idStr,
			name: p.name || p.full_name || p.short_name || "Facebook User",
			gender: mapGender(p.gender != null ? p.gender : p.gender_code),
			type: normalizeType(p.type || p.__typename),
			nickname: p.nickname || p.custom_nickname || null,
			profilePicture: pictureUrl(p.profile_picture || p.profilePicture || p.picture || p.thumb_src || p.thumbSrc)
		});
	}
	if (!participants.length && Array.isArray(thread.participant_ids)) {
		for (const id of thread.participant_ids) {
			const idStr = String(id);
			if (seen.has(idStr)) continue;
			seen.add(idStr);
			participants.push({ id: idStr, name: "Facebook User", gender: "unknown", type: "User", nickname: null, profilePicture: null });
		}
	}
	return participants;
}

function extractAdminIDs(thread) {
	const ids = new Set();
	const collect = (value) => {
		if (value == null) return;
		if (Array.isArray(value)) return value.forEach(collect);
		if (typeof value === "object") {
			const node = unwrapNode(value);
			const id = node.id || node.fbid || node.user_id;
			if (id != null) ids.add(String(id));
			if (Array.isArray(value.edges)) value.edges.forEach(collect);
			return;
		}
		ids.add(String(value));
	};
	collect(thread.admin_ids);
	collect(thread.adminIds);
	collect(thread.admins);
	collect(thread.thread_admins);
	if (thread.customization) {
		collect(thread.customization.admin_ids);
		collect(thread.customization.admins);
	}
	return [...ids].map((id) => ({ id }));
}

function extractNicknames(thread, participants) {
	const nicknames = {};
	if (thread.nicknames && typeof thread.nicknames === "object" && !Array.isArray(thread.nicknames)) {
		for (const [k, v] of Object.entries(thread.nicknames)) {
			if (v) nicknames[String(k)] = String(v);
		}
	}
	for (const p of participants) {
		if (p.nickname) nicknames[p.id] = String(p.nickname);
	}
	const customization = thread.customization_info || thread.customization || {};
	const customizations = edgesToArray(
		customization.participant_customizations || customization.participantCustomizations
		|| thread.participant_customizations || thread.participantCustomizations
	);
	for (const item of customizations) {
		const node = unwrapNode(item) || {};
		const id = node.participant_id || node.participantId || node.id
			|| (node.participant && (node.participant.id || node.participant.fbid));
		const nickname = node.nickname || node.custom_nickname || node.name;
		if (id != null && nickname) nicknames[String(id)] = String(nickname);
	}
	return nicknames;
}

function folderOf(thread, fallbackTags) {
	const candidates = [
		thread.folder, thread.folder_name, thread.folderName,
		thread.thread_folder, thread.tag
	];
	for (const c of candidates) {
		if (typeof c === "string" && c) return c.toUpperCase();
	}
	if (Array.isArray(thread.tags)) {
		for (const tag of thread.tags) {
			const t = String(typeof tag === "object" ? (tag.name || tag.tag || "") : tag).toUpperCase();
			if (["INBOX", "PENDING", "OTHER", "SPAM", "ARCHIVED"].includes(t)) return t;
		}
	}
	if (Array.isArray(fallbackTags) && fallbackTags.length) {
		const t = String(fallbackTags[0]).toUpperCase();
		if (t) return t;
	}
	return "INBOX";
}

function threadIdOf(thread) {
	const key = thread.thread_key || {};
	const id = key.thread_fbid || key.other_user_id || thread.thread_fbid
		|| thread.other_user_id || thread.thread_id || thread.id || thread.threadID;
	return id == null ? null : String(id);
}

function isThreadObject(node) {
	if (!node || typeof node !== "object" || Array.isArray(node)) return false;
	if (node.thread_key || node.thread_fbid || node.thread_type != null) return true;
	if (typeof node.__typename === "string" && /thread/i.test(node.__typename)) return true;
	if (node.id != null && (node.all_participants || node.participants)
		&& (node.name !== undefined || node.customization || node.unread_count !== undefined
			|| node.message_count !== undefined || node.last_message || node.folder || node.updated_time)) return true;
	return false;
}

function collectThreadNodes(root) {
	const found = [];
	const seenObjects = new WeakSet();
	const seenIds = new Set();
	(function walk(node, depth) {
		if (node == null || typeof node !== "object" || depth > 12) return;
		if (seenObjects.has(node)) return;
		seenObjects.add(node);
		if (isThreadObject(node)) {
			const id = threadIdOf(node);
			if (id && !seenIds.has(id)) {
				seenIds.add(id);
				found.push(node);
			}
		}
		const children = Array.isArray(node) ? node : Object.values(node);
		for (const child of children) walk(child, depth + 1);
	})(root, 0);
	return found;
}

function normalizeThread(thread, session, fallbackTags) {
	const selfID = session && typeof session.getCurrentUserID === "function"
		? session.getCurrentUserID()
		: (session && session.userID) || "";
	const threadID = threadIdOf(thread) || "";
	const participantsRaw = extractParticipants(thread);
	const participantIDs = participantsRaw.map((p) => p.id);
	const participants = participantsRaw.map((p) => ({ id: p.id, name: p.name }));
	const userInfo = participantsRaw.map((p) => ({
		id: p.id, name: p.name, gender: p.gender, type: p.type
	}));
	const key = thread.thread_key || {};
	const typeRaw = thread.thread_type;
	const isGroup = (typeof typeRaw === "string" && /group/i.test(typeRaw))
		|| typeRaw === 2
		|| Boolean(key.thread_fbid)
		|| participantIDs.length > 2;
	const others = participantsRaw.filter((p) => p.id !== String(selfID));
	const customName = (thread.customization_info && (thread.customization_info.custom_name || thread.customization_info.name))
		|| (thread.customization && (thread.customization.custom_name || thread.customization.name));
	let name = thread.name || thread.thread_name || thread.title || customName || "";
	if (!name) {
		name = isGroup
			? others.map((p) => p.name).join(", ")
			: (others[0] ? others[0].name : (participantsRaw[0] ? participantsRaw[0].name : ""));
	}
	const customization = {
		...(thread.customization || {}),
		...(thread.customization_info || {}),
		...(thread.thread_customization || {})
	};
	const theme = customization.theme || thread.theme || {};
	const color = customization.color || customization.outgoing_bubble_color
		|| customization.bubble_color || theme.color || theme.id || thread.color || null;
	const emoji = customization.emoji || customization.thread_icon || thread.emoji || thread.thread_icon || null;
	const imageSrc = pictureUrl(
		thread.image_src || thread.imageSrc || thread.image || thread.group_image
		|| customization.image || customization.group_image || thread.thread_image
	);
	const timestamp = toMillis(
		thread.updated_time_precise || thread.updated_time || thread.timestamp
		|| (thread.last_message && (thread.last_message.timestamp_precise || thread.last_message.timestamp))
		|| thread.last_message_timestamp || thread.lastMessageTimestamp
	);
	const approvalQueueRaw = edgesToArray(thread.approval_queue || thread.approvalQueue || customization.approval_queue);
	return {
		threadID,
		threadName: name,
		name,
		isGroup,
		threadType: isGroup ? 2 : 1,
		folder: folderOf(thread, fallbackTags),
		participantIDs,
		participants,
		userInfo,
		adminIDs: extractAdminIDs(thread),
		nicknames: extractNicknames(thread, participantsRaw),
		emoji,
		color,
		threadTheme: { id: theme.id || theme.theme_id || color || null },
		imageSrc,
		unreadCount: Number(thread.unread_count != null ? thread.unread_count : (thread.unreadCount || 0)) || 0,
		messageCount: Number(thread.message_count != null ? thread.message_count : (thread.messages_count != null ? thread.messages_count : (thread.messageCount || 0))) || 0,
		timestamp,
		lastMessageTimestamp: timestamp,
		approvalMode: Boolean(thread.approval_mode || customization.approval_mode || thread.approvalMode),
		approvalQueue: approvalQueueRaw.map((item) => {
			const node = unwrapNode(item);
			return node && node.id != null ? { id: String(node.id) } : node;
		}).filter(Boolean),
		snippet: thread.snippet || (thread.last_message && thread.last_message.snippet) || null
	};
}

function minimalThread(threadID) {
	return {
		threadID: String(threadID),
		threadName: "",
		name: "",
		participantIDs: [],
		userInfo: [],
		participants: [],
		adminIDs: [],
		nicknames: {},
		emoji: null,
		color: null,
		threadTheme: { id: null },
		imageSrc: null,
		approvalMode: false,
		approvalQueue: [],
		isGroup: false,
		threadType: 1,
		folder: "INBOX",
		unreadCount: 0,
		messageCount: 0,
		timestamp: 0,
		lastMessageTimestamp: 0
	};
}

function normalizeTags(tags) {
	if (typeof tags === "string") tags = [tags];
	if (!Array.isArray(tags) || !tags.length) return ["INBOX"];
	const out = tags
		.map((t) => String(t || "").trim().toUpperCase())
		.map((t) => (t === "" ? "INBOX" : t));
	return [...new Set(out)];
}

function createInfo(session, http, graphql, deps = {}) {
	const client = http || (session && session.http) || createHttpClient(session, deps);
	const gql = graphql || createGraphql(session, client, deps);
	// v2.9.90 caches (clock + TTLs injectable for tests).
	const cacheNow = typeof deps.now === "function" ? deps.now : Date.now;
	const infoCacheTtlMs = Number.isFinite(deps.infoCacheTtlMs) && deps.infoCacheTtlMs >= 0
		? deps.infoCacheTtlMs
		: INFO_CACHE_TTL_MS;
	const threadListRefreshMs = Number.isFinite(deps.threadListRefreshMs) && deps.threadListRefreshMs >= 0
		? deps.threadListRefreshMs
		: THREAD_LIST_REFRESH_MS;
	const userCache = new Map(); // id -> { at, user }
	const threadCache = new Map(); // id -> { at, thread }
	const threadListCache = new Map(); // key -> { at, threads }
	function cloneCached(value) {
		try {
			return JSON.parse(JSON.stringify(value));
		} catch (_) {
			return value;
		}
	}
	function freshEntry(map, key, ttlMs) {
		const entry = map.get(key);
		if (!entry) return null;
		if (cacheNow() - entry.at >= ttlMs) {
			map.delete(key);
			return null;
		}
		return entry;
	}

	async function fetchUserInfoPrimary(ids) {
		const fields = buildCommonForm(session, {});
		ids.forEach((id, i) => {
			fields[`ids[${i}]`] = String(id);
		});
		const res = await client.postForm(deps.userInfoUrl || USER_INFO_URL, fields);
		if (res.status >= 400) {
			const cls = res.status === 401 ? "auth" : res.status >= 500 ? "network" : "unknown";
			throw classifiedError(`User info request failed (HTTP ${res.status})`, cls, { statusCode: res.status });
		}
		const parsed = res.json();
		const payload = (parsed && parsed.payload) || parsed || {};
		const profiles = payload.profiles || parsed.profiles || payload;
		const byId = new Map();
		if (Array.isArray(profiles)) {
			for (const p of profiles) {
				const node = unwrapNode(p);
				if (node && (node.id || node.fbid)) byId.set(String(node.id || node.fbid), node);
			}
		} else if (profiles && typeof profiles === "object") {
			for (const [k, v] of Object.entries(profiles)) {
				if (v && typeof v === "object") byId.set(String((v.id || v.fbid || k)), v);
			}
		}
		return byId;
	}

	async function fetchUserInfoGraphql(ids) {
		const query = "query ZKUserInfoQuery($ids: [ID!]!) { nodes(ids: $ids) { id name "
			+ "... on User { first_name gender username profile_picture { uri } } "
			+ "... on Page { username profile_picture { uri } } } }";
		const parsed = await gql.postGraphql({
			docId: null,
			query,
			friendlyName: "ZKUserInfoQuery",
			variables: { ids: ids.map(String) }
		});
		const byId = new Map();
		const wanted = new Set(ids.map(String));
		const seen = new WeakSet();
		(function walk(node, depth) {
			if (node == null || typeof node !== "object" || depth > 10) return;
			if (seen.has(node)) return;
			seen.add(node);
			if (!Array.isArray(node) && node.id != null && wanted.has(String(node.id)) && (node.name || node.first_name)) {
				byId.set(String(node.id), node);
			}
			const children = Array.isArray(node) ? node : Object.values(node);
			for (const child of children) walk(child, depth + 1);
		})(parsed, 0);
		return byId;
	}

	function getUserInfo(ids, callback) {
		const promise = (async () => {
			const idList = (Array.isArray(ids) ? ids : [ids])
				.filter((id) => id != null && String(id) !== "")
				.map(String);
			if (!idList.length) throw classifiedError("getUserInfo requires at least one id", "validation");
			// v2.9.90: serve fresh per-id cache entries without a
			// Facebook round-trip; fetch only the rest.
			const out = {};
			const toFetch = [];
			for (const id of idList) {
				const cached = freshEntry(userCache, id, infoCacheTtlMs);
				if (cached) out[id] = cloneCached(cached.user);
				else toFetch.push(id);
			}
			if (!toFetch.length) return out;
			let byId = new Map();
			try {
				byId = await fetchUserInfoPrimary(toFetch);
			} catch (err) {
				if (isSessionDead(err)) throw err;
				byId = new Map(); // fall through to GraphQL, then placeholders
			}
			const missing = toFetch.filter((id) => !byId.has(id));
			if (missing.length) {
				try {
					const gqlById = await fetchUserInfoGraphql(missing);
					for (const [k, v] of gqlById.entries()) byId.set(k, v);
				} catch (err) {
					if (isSessionDead(err)) throw err;
					// placeholders below keep the bot alive on transient failures
				}
			}
			for (const id of toFetch) {
				if (byId.has(id)) {
					const user = normalizeUser(byId.get(id), id);
					userCache.set(id, { at: cacheNow(), user: cloneCached(user) });
					out[id] = user;
				} else {
					out[id] = placeholderUser(id); // transient: never cached
				}
			}
			return out;
		})();
		return withCallback(promise, callback);
	}

	function getThreadList(limit, timestamp, tags, callback) {
		if (typeof timestamp === "function") {
			callback = timestamp;
			timestamp = null;
		}
		if (typeof tags === "function") {
			callback = tags;
			tags = undefined;
		}
		const promise = (async () => {
			const cappedLimit = Math.max(1, Math.min(Number(limit) || 20, 100));
			const normalizedTags = normalizeTags(tags);
			const before = timestamp ? timestamp : null;
			// v2.9.90: at most one Facebook refresh per key per
			// THREAD_LIST_REFRESH_MS — bursts of list reads ride
			// the cached copy instead of re-querying.
			const cacheKey = `${cappedLimit}|${normalizedTags.join(",")}|${before == null ? "" : before}`;
			const cached = freshEntry(threadListCache, cacheKey, threadListRefreshMs);
			if (cached) return cloneCached(cached.threads);
			const { raw } = await gql.getSeqIDWithRaw({
				limit: cappedLimit,
				tags: normalizedTags,
				before
			});
			const nodes = collectThreadNodes(raw);
			const threads = nodes.map((node) => normalizeThread(node, session, normalizedTags));
			threads.sort((a, b) => b.timestamp - a.timestamp);
			threadListCache.set(cacheKey, { at: cacheNow(), threads: cloneCached(threads) });
			return threads;
		})();
		return withCallback(promise, callback);
	}

	function getThreadInfo(threadID, callback) {
		const promise = (async () => {
			if (threadID == null || String(threadID) === "") {
				throw classifiedError("getThreadInfo requires a threadID", "validation");
			}
			const id = String(threadID);
			// v2.9.90: 30-minute per-thread cache for real results.
			const cachedThread = freshEntry(threadCache, id, infoCacheTtlMs);
			if (cachedThread) return cloneCached(cachedThread.thread);
			try {
				const parsed = await gql.postGraphql({
					docId: THREAD_INFO_DOC_ID,
					friendlyName: "ZKThreadInfoQuery",
					variables: {
						thread_id: id,
						message_limit: 0,
						load_messages: false,
						load_read_receipts: false,
						before: null
					}
				});
				const nodes = collectThreadNodes(parsed);
				const match = nodes.find((n) => threadIdOf(n) === id);
				if (match) {
					const normalized = normalizeThread(match, session, null);
					threadCache.set(id, { at: cacheNow(), thread: cloneCached(normalized) });
					return normalized;
				}
				// accept an id-less thread node (some payloads omit
				// thread_key) but never a different thread's data
				const idless = nodes.find((n) => !threadIdOf(n));
				if (idless) {
					const normalized = normalizeThread(idless, session, null);
					normalized.threadID = id;
					threadCache.set(id, { at: cacheNow(), thread: cloneCached(normalized) });
					return normalized;
				}
			} catch (err) {
				if (isSessionDead(err)) throw err;
				// fall through to the thread-list lookup
			}
			try {
				const list = await getThreadList(100, null, ["INBOX", "PENDING", "OTHER"]);
				const found = list.find((t) => t.threadID === id);
				if (found) {
					threadCache.set(id, { at: cacheNow(), thread: cloneCached(found) });
					return found;
				}
			} catch (err) {
				if (isSessionDead(err)) throw err;
			}
			return minimalThread(id);
		})();
		return withCallback(promise, callback);
	}

	/**
	 * Emoji image URL. ZK fallback: Facebook's emoji CDN paths are
	 * versioned and not derivable from the glyph, so the ZK engine
	 * serves the equivalent Twemoji asset (same codepoints) instead
	 * of guessing a facebook.com URL that would 404.
	 */
	function getEmojiUrl(emoji, callback) {
		let url = "";
		if (emoji) {
			const codepoints = [...String(emoji)]
				.map((ch) => ch.codePointAt(0).toString(16))
				.filter((cp) => cp !== "fe0f");
			if (codepoints.length) {
				url = `https://cdn.jsdelivr.net/gh/twitter/twemoji@14.0.2/assets/72x72/${codepoints.join("-")}.png`;
			}
		}
		if (typeof callback === "function") callback(null, url);
		return url;
	}

	function resolvePhotoUrl(photo, callback) {
		const promise = (async () => {
			if (photo && typeof photo === "object") {
				const direct = pictureUrl(photo);
				if (direct) return direct;
				if (photo.id != null) photo = photo.id;
			}
			const raw = String(photo == null ? "" : photo).trim();
			if (!raw) throw classifiedError("resolvePhotoUrl requires a photo id or url", "validation");
			if (/^https?:\/\//i.test(raw) && !/[?&]fbid=/.test(raw) && !/\/photo\//.test(raw)) return raw;
			let id = raw;
			const fbidMatch = /[?&]fbid=(\d+)/.exec(raw) || /\/photos\/[^/]+\/(\d+)/.exec(raw);
			if (fbidMatch) id = fbidMatch[1];
			try {
				const res = await client.get(`${PHOTO_PAGE_URL}${encodeURIComponent(id)}`);
				if (res.status < 400) {
					const og = /property=["']og:image["'][^>]*content=["']([^"']+)["']/i.exec(res.text)
						|| /content=["']([^"']+)["'][^>]*property=["']og:image["']/i.exec(res.text);
					if (og && og[1]) return og[1].replace(/&amp;/gi, "&");
				}
			} catch (_) {
				// graceful fallback below
			}
			return `https://graph.facebook.com/${encodeURIComponent(id)}/picture?type=large`;
		})();
		return withCallback(promise, callback);
	}

	/**
	 * ZK v2.9.37: thread history over the graphqlbatch
	 * message_thread doc. This is the fetch-back backbone for
	 * native-send verification (music/avatar) on the zk engine:
	 * a send is only claimed visible when its messageID shows
	 * up here with a renderable attachment. Formatting is
	 * tolerant — odd nodes degrade to minimal shapes instead of
	 * throwing, so one strange message cannot fail the fetch.
	 */
	function getThreadHistory(threadID, amount, timestamp, callback) {
		let cb = callback;
		let before = timestamp;
		if (typeof timestamp === "function") {
			cb = timestamp;
			before = null;
		}
		const promise = (async () => {
			if (threadID == null || String(threadID) === "") {
				throw classifiedError("getThreadHistory requires a threadID", "validation");
			}
			const id = String(threadID);
			const limit = Number(amount) > 0 ? Math.floor(Number(amount)) : 10;
			const docId = deps.threadHistoryDocId
				|| (typeof process !== "undefined" && process.env && process.env.ZK_THREAD_HISTORY_DOC_ID)
				|| THREAD_HISTORY_DOC_ID;
			const parsed = await gql.postBatch({
				o0: {
					doc_id: docId,
					query_params: {
						id,
						message_limit: limit,
						load_messages: 1,
						load_read_receipts: false,
						before: before != null ? before : null
					}
				}
			}, { friendlyName: "ZKThreadHistoryQuery" });
			return formatThreadHistory(parsed, id);
		})();
		return withCallback(promise, cb);
	}

	function getMessage(threadID, messageID, callback) {
		// ZK v2.9.88: single-message lookup over thread
		// history (the angry-unsend ownership fallback needs
		// the reacted message's senderID for bot messages
		// sent before a restart, when the sent registry is
		// empty). Searches the newest 50; resolves null when
		// the message is not in that window (callers treat
		// null as "unproven", never as proof).
		let cb = callback;
		let tid = threadID;
		let mid = messageID;
		if (typeof messageID === "function") {
			cb = messageID;
			mid = threadID;
			tid = null;
		}
		const promise = (async () => {
			if (mid == null || String(mid) === "") {
				throw classifiedError("getMessage requires a messageID", "validation");
			}
			if (tid == null || String(tid) === "") {
				throw classifiedError("getMessage requires a threadID", "validation");
			}
			const history = await getThreadHistory(String(tid), 50, null);
			if (!Array.isArray(history)) return null;
			return history.find((m) => m && String(m.messageID) === String(mid)) || null;
		})();
		return withCallback(promise, cb);
	}

	return {
		getUserInfo,
		getThreadList,
		getThreadInfo,
		getThreadHistory,
		getMessage,
		getEmojiUrl,
		resolvePhotoUrl
	};
}

module.exports = {
	createInfo,
	withCallback,
	mapGender,
	normalizeUser,
	normalizeThread,
	collectThreadNodes,
	minimalThread,
	placeholderUser,
	formatThreadHistory,
	formatHistoryMessage,
	formatHistoryAttachment,
	USER_INFO_URL,
	INFO_CACHE_TTL_MS,
	THREAD_LIST_REFRESH_MS,
	THREAD_INFO_DOC_ID,
	THREAD_HISTORY_DOC_ID
};
