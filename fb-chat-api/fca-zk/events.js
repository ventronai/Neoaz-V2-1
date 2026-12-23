"use strict";

/**
 * FCA ZK engine (original, by ZK Zihad) — MQTT payload -> GoatBot
 * event translation.
 *
 * Pure functions only: no network, no session mutation, and NO
 * self-message filtering here (mqtt.js owns the selfListen /
 * selfListenEvent policy). Everything is defensive about field
 * naming because Facebook's delta payloads have used several
 * spellings over the years (threadKey.thread_fbid vs threadId,
 * messageMetadata.actorFbId vs senderId, and so on).
 *
 * Event shapes produced (the GoatBot handler contract):
 *   message / message_reply   { senderID, body, threadID, messageID,
 *                               attachments, mentions, timestamp,
 *                               isGroup, participantIDs, isUnread,
 *                               messageReply? }
 *   message_reaction          { userID, senderID, reaction, messageID,
 *                               threadID, timestamp }
 *   message_unsend            { senderID, messageID, threadID, timestamp }
 *   read_receipt              { threadID, userID, senderID, messageID?,
 *                               timestamp, receiptType }
 *   typ                       { threadID, senderID, userID, isTyping,
 *                               timestamp }
 *   presence                  { userID, senderID, statuses, presence,
 *                               timestamp }
 *   event (log events)        { type:"event", author, senderID,
 *                               logMessageType, logMessageData,
 *                               threadID, timestamp, isGroup,
 *                               participantIDs }
 */

let zkErrors = null;
try {
  zkErrors = require("../src/zkErrors");
} catch (_) {
  zkErrors = null;
}

// Numeric reaction ids -> emoji. 1 love, 2 laugh, 3 wow, 4 sad,
// 5 angry, 6 like, 7 dislike.
const REACTION_BY_ID = Object.freeze({
  1: "\u2764\uFE0F", // ❤️
  2: "\uD83D\uDE06", // 😆
  3: "\uD83D\uDE2E", // 😮
  4: "\uD83D\uDE22", // 😢
  5: "\uD83D\uDE21", // 😡
  6: "\uD83D\uDC4D", // 👍
  7: "\uD83D\uDC4E" // 👎
});

function str(value) {
  return value == null ? "" : String(value);
}

function firstString() {
  for (let i = 0; i < arguments.length; i++) {
    const v = arguments[i];
    if (v != null && String(v) !== "") return String(v);
  }
  return "";
}

/** Normalise any timestamp-ish value to a millisecond string. */
function toMsTimestamp(value) {
  if (value == null || value === "") return String(Date.now());
  const n = typeof value === "number" ? value : Number(String(value).trim());
  if (!Number.isFinite(n) || n <= 0) return String(Date.now());
  // 10-digit values are seconds, 13-digit are milliseconds.
  return String(n < 1e12 ? Math.round(n * 1000) : Math.round(n));
}

function toNumberOrNull(value) {
  if (value == null || value === "") return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function deltaClass(delta) {
  const raw =
    delta.class ||
    delta.deltaClass ||
    delta.delta_class ||
    delta.className ||
    delta.type ||
    delta.__typename ||
    delta.deltaType ||
    "";
  return String(raw).toLowerCase();
}

function threadKeyOf(delta) {
  if (!delta || typeof delta !== "object") return {};
  // ZK v2.9.86: the live wire nests the threadKey in several
  // places — NewMessage carries it under messageMetadata,
  // ClientPayload inner deltas under their own wrapper
  // (deltaMessageReply.message.messageMetadata,
  // deltaMessageReaction.threadKey, ...). Walk every known
  // container instead of only the top two.
  const replyMsg = delta.deltaMessageReply && delta.deltaMessageReply.message;
  const candidates = [
    delta.threadKey,
    delta.thread_key,
    delta.messageMetadata && delta.messageMetadata.threadKey,
    delta.messageMetadata && delta.messageMetadata.thread_key,
    replyMsg && replyMsg.messageMetadata && replyMsg.messageMetadata.threadKey,
    delta.deltaMessageReaction && delta.deltaMessageReaction.threadKey,
    delta.deltaRecallMessageData && delta.deltaRecallMessageData.threadKey,
    delta.deltaRemoveMessage && delta.deltaRemoveMessage.threadKey,
    delta.deltaMessageEdit && delta.deltaMessageEdit.threadKey,
    delta.message && delta.message.messageMetadata && delta.message.messageMetadata.threadKey
  ];
  for (const c of candidates) {
    if (c && typeof c === "object") return c;
  }
  return {};
}

function extractThreadID(delta) {
  const key = threadKeyOf(delta);
  // ZK v2.9.86 root cause: the real Mercury threadKey spells
  // the group id `threadFbId` and the 1:1 id `otherUserFbId`.
  // This extractor only knew thread_fbid/threadFbid and
  // other_user_id/otherUserId, so every live event normalized
  // to threadID="" and the handler dropped it before command
  // resolution. Real spellings first; legacy spellings kept.
  return firstString(
    key.threadFbId,
    key.thread_fbid,
    key.threadFbid,
    delta.threadId,
    delta.threadID,
    delta.thread_id,
    delta.thread_fbid,
    delta.threadFbid,
    key.otherUserFbId,
    key.other_user_id,
    key.otherUserId,
    delta.otherUserFbId,
    delta.other_user_id,
    delta.otherUserId
  );
}

function extractSenderID(delta) {
  const meta = delta.messageMetadata || {};
  return firstString(
    meta.actorFbId,
    meta.actor_fbid,
    delta.actorFbId,
    delta.actor_fbid,
    delta.actorId,
    delta.actor_id,
    delta.authorId,
    delta.author_id,
    delta.senderId,
    delta.senderID,
    delta.sender_id,
    delta.sender_fbid,
    delta.senderFbId,
    delta.authorFbId,
    delta.author,
    delta.userId,
    delta.userID,
    delta.from && delta.from.id,
    delta.sender && delta.sender.id
  );
}

function participantIdOf(item) {
  if (item == null) return "";
  if (typeof item === "string" || typeof item === "number") return String(item);
  if (typeof item === "object") {
    return firstString(
      item.userFbId,
      item.user_fbid,
      item.fbid,
      item.id,
      item.userId,
      item.userID,
      item.participantId,
      item.node && participantIdOf(item.node),
      item.user && participantIdOf(item.user)
    );
  }
  return "";
}

function extractParticipantIDs(delta) {
  const sources = [
    delta.participantIDs,
    delta.participantIds,
    delta.participants,
    delta.threadParticipants,
    delta.participant_ids
  ];
  for (const src of sources) {
    let list = null;
    if (Array.isArray(src)) list = src;
    else if (src && Array.isArray(src.nodes)) list = src.nodes;
    else if (src && Array.isArray(src.edges)) list = src.edges;
    if (list && list.length) {
      const ids = list.map(participantIdOf).filter(Boolean);
      if (ids.length) return Array.from(new Set(ids));
    }
  }
  return [];
}

function computeIsGroup(delta, threadID, senderID, participantIDs) {
  const key = threadKeyOf(delta);
  // ZK v2.9.86: threadFbId present = group thread;
  // otherUserFbId present = 1:1 (same rule the wire uses).
  if (key.threadFbId || key.thread_fbid || key.threadFbid) return true;
  if (key.otherUserFbId || key.other_user_id || key.otherUserId) return false;
  if (participantIDs.length > 2) return true;
  if (typeof delta.isGroup === "boolean") return delta.isGroup;
  if (typeof delta.is_group === "boolean") return delta.is_group;
  return Boolean(threadID && senderID && threadID !== senderID);
}

function baseFields(delta) {
  const threadID = extractThreadID(delta);
  const senderID = extractSenderID(delta);
  const participantIDs = extractParticipantIDs(delta);
  const meta = delta.messageMetadata || {};
  return {
    threadID,
    senderID,
    messageID: extractMessageID(delta),
    adminText: firstString(meta.adminText, delta.adminTextMessage),
    timestamp: toMsTimestamp(
      delta.timestamp != null
        ? delta.timestamp
        : meta.timestamp != null
          ? meta.timestamp
          : delta.actionTimestamp != null
            ? delta.actionTimestamp
            : delta.time != null
              ? delta.time
              : delta.ts
    ),
    isGroup: computeIsGroup(delta, threadID, senderID, participantIDs),
    participantIDs
  };
}

function extractMessageID(delta) {
  const meta = delta.messageMetadata || {};
  return firstString(
    delta.messageId,
    delta.messageID,
    delta.message_id,
    meta.messageId,
    meta.message_id,
    delta.mid,
    delta.targetMessageId,
    delta.target_message_id
  );
}

function extractOfflineThreadingId(delta) {
  const meta = delta.messageMetadata || {};
  return firstString(
    delta.offlineThreadingId,
    delta.offline_threading_id,
    meta.offlineThreadingId,
    meta.offline_threading_id
  );
}

// ---------------- attachments ----------------

function attachmentTypeOf(att) {
  const raw = String(
    att.attach_type || att.attachType || att.type || att.__typename || att.kind || ""
  ).toLowerCase();
  // SelfieSticker attachments (mautrix-meta
  // AttachmentType 10) normalize as plain stickers.
  if (raw.includes("selfie")) return "sticker";
  if (Number(att.attachment_type != null ? att.attachment_type : att.attachmentType) === 10)
    return "sticker";
  if (raw.includes("sticker")) return "sticker";
  if (raw.includes("animated") || raw.includes("gif")) return "animated_image";
  if (raw.includes("video")) return "video";
  if (raw.includes("audio") || raw.includes("voice")) return "audio";
  if (raw.includes("photo") || raw.includes("image") || raw.includes("picture")) return "photo";
  if (raw.includes("share") || raw.includes("link")) return "share";
  if (raw.includes("location")) return "location";
  if (raw.includes("file") || raw.includes("document")) return "file";
  // Field-shape fallbacks when no usable type string is present.
  if (att.stickerId || att.sticker_id || att.sticker) return "sticker";
  if (att.videoUrl || att.playableUrl || att.video) return "video";
  if (att.audioUrl || att.audio) return "audio";
  if (att.share || att.shareableAttachment) return "share";
  if (att.image || att.mercuryURL || att.previewUrl || att.largePreviewUrl) return "photo";
  if (att.filename || att.fileName || att.fileSize) return "file";
  return "file";
}

function imageField(att, field) {
  const img = att.image || att.photo || att.picture || {};
  if (img && typeof img === "object") {
    if (field === "url") return firstString(img.url, img.uri, img.src);
    return img[field];
  }
  return undefined;
}

function normalizeAttachment(att) {
  if (!att || typeof att !== "object") return null;
  const type = attachmentTypeOf(att);
  const share = att.share || att.shareableAttachment || {};
  const id = firstString(
    att.ID,
    att.id,
    att.fbid,
    att.attachmentId,
    att.attachment_id,
    att.stickerId,
    att.sticker_id,
    att.sticker && att.sticker.id,
    share.id
  );
  // The playable/animated source wins for its own type; previewUrl
  // is only a fallback there (it is a still frame, not the media).
  const typeUrl =
    type === "animated_image"
      ? firstString(att.animatedUrl, att.animated_url, att.gifUrl)
      : type === "video"
        ? firstString(att.videoUrl, att.playableUrl, att.video && (att.video.url || att.video.playableUrl))
        : type === "audio"
          ? firstString(att.audioUrl, att.audio && att.audio.url)
          : "";
  const url = firstString(
    typeUrl,
    att.mercuryURL,
    att.url,
    att.uri,
    att.previewUrl,
    att.preview_url,
    imageField(att, "url"),
    att.largePreviewUrl,
    att.videoUrl,
    att.playableUrl,
    att.video && (att.video.url || att.video.playableUrl),
    att.animatedUrl,
    att.audioUrl,
    att.audio && att.audio.url,
    share.uri,
    share.url,
    att.shareUrl,
    att.fileUrl,
    att.downloadUrl
  );
  const previewUrl = firstString(
    att.previewUrl,
    att.preview_url,
    att.largePreviewUrl,
    imageField(att, "url"),
    att.thumbnailUrl,
    att.videoPreviewUrl
  );
  const filename = firstString(att.filename, att.fileName, att.name, share.title);
  let duration = toNumberOrNull(att.duration);
  if (duration == null) {
    const ms = toNumberOrNull(att.durationMs != null ? att.durationMs : att.duration_ms);
    if (ms != null) duration = ms / 1000;
  }
  const out = {
    type,
    ID: id,
    id,
    url,
    previewUrl,
    filename,
    name: filename,
    mimeType: firstString(att.mimeType, att.mime_type, att.contentType, att.content_type),
    width: toNumberOrNull(att.width != null ? att.width : imageField(att, "width")),
    height: toNumberOrNull(att.height != null ? att.height : imageField(att, "height")),
    duration
  };
  if (type === "share") {
    out.title = firstString(share.title, att.title);
    out.description = firstString(share.description, att.description);
  }
  if (type === "sticker") {
    out.stickerID = id;
    // Keep generic sticker pack + label fields.
    const pack = att.pack && typeof att.pack === "object" ? att.pack : {};
    const packID = firstString(pack.id, pack.pack_id, pack.packId, att.packID, att.pack_id, att.packId);
    if (packID) out.packID = packID;
    const packName = firstString(pack.name, pack.title, att.packName);
    if (packName) out.packName = packName;
    const label = firstString(
      att.label,
      att.description,
      att.caption,
      att.accessibilitySummaryText,
      att.accessibility_summary_text
    );
    if (label) out.label = label;
    const sprite = att.sprite_image && typeof att.sprite_image === "object"
      ? att.sprite_image
      : (att.spriteImage && typeof att.spriteImage === "object" ? att.spriteImage : {});
    const spriteUrl = firstString(att.spriteUrl, att.sprite_url, sprite.uri, sprite.url);
    if (spriteUrl) out.spriteUrl = spriteUrl;
  }
  // Preserve the raw typename so native-kind
  // detection (music XMA) survives normalization.
  const typename = firstString(att.__typename, att.typename);
  if (typename) out.typename = typename;
  return out;
}

function normalizeAttachments(delta) {
  let list = [];
  if (Array.isArray(delta.attachments)) list = delta.attachments;
  else if (delta.message && Array.isArray(delta.message.attachments)) list = delta.message.attachments;
  else if (delta.attachment && typeof delta.attachment === "object") list = [delta.attachment];
  else if (delta.extensibleAttachment && typeof delta.extensibleAttachment === "object") {
    list = [delta.extensibleAttachment];
  }
  const out = list.map(normalizeAttachment).filter(Boolean);
  const stickerId = firstString(
    delta.stickerId,
    delta.sticker_id,
    delta.sticker && delta.sticker.id,
    delta.sticker && delta.sticker.stickerId
  );
  if (stickerId && !out.some((a) => a.type === "sticker")) {
    out.push(normalizeAttachment({ attach_type: "sticker", id: stickerId }));
  }
  return out;
}

// ---------------- mentions & replies ----------------

function mentionIdOf(item) {
  if (!item || typeof item !== "object") return "";
  return firstString(item.id, item.uid, item.userId, item.userID, item.fbid, item.i);
}

function normalizeMentions(delta, body) {
  const text = typeof body === "string" ? body : "";
  const threadID = extractThreadID(delta);
  const out = {};
  const meta = delta.messageMetadata || {};
  // ZK v3.0.1: Mercury carries mentions as data.prng JSON
  // ([{i,o,l}]) on NewMessage and quoted messages alike —
  // the legacy formatter parses it, FCA ZK never did, so
  // mention-bearing replies normalized with empty mentions.
  let prngList = null;
  const prngRaw = delta.data && typeof delta.data === "object" ? delta.data.prng : null;
  if (typeof prngRaw === "string" && prngRaw) {
    try {
      const parsed = JSON.parse(prngRaw);
      if (Array.isArray(parsed)) prngList = parsed;
    } catch (_) { prngList = null; }
  } else if (Array.isArray(prngRaw)) {
    prngList = prngRaw;
  }
  const sources = [delta.mentions, meta.mentions, delta.mentionsData, delta.mentionData, prngList];
  for (const src of sources) {
    if (!src) continue;
    if (Array.isArray(src)) {
      for (const item of src) {
        const uid = mentionIdOf(item);
        if (!uid) continue;
        const offset = toNumberOrNull(item.offset != null ? item.offset : item.o);
        const length = toNumberOrNull(item.length != null ? item.length : item.l);
        let tag = "";
        if (offset != null && length != null && length > 0) {
          tag = text.slice(offset, offset + length);
        }
        if (!tag) tag = firstString(item.name, item.tag, item.text);
        if (!tag) tag = uid === threadID ? "@everyone" : `@${uid}`;
        out[uid] = tag;
      }
      if (Object.keys(out).length) return out;
    } else if (typeof src === "object") {
      // Already-normalised { uid: tag } form.
      for (const key of Object.keys(src)) {
        const uid = String(key);
        if (!uid) continue;
        const value = src[key];
        out[uid] =
          typeof value === "string" && value
            ? value
            : uid === threadID
              ? "@everyone"
              : `@${uid}`;
      }
      if (Object.keys(out).length) return out;
    }
  }
  return out;
}

function replyBodyOf(reply) {
  if (!reply || typeof reply !== "object") return "";
  if (typeof reply.body === "string") return reply.body;
  if (typeof reply.text === "string") return reply.text;
  if (reply.message && typeof reply.message.text === "string") return reply.message.text;
  if (reply.message && typeof reply.message.body === "string") return reply.message.body;
  return "";
}

// ZK v3.0.1: a reply target id arrives in many spellings —
// a bare string, { id }, { messageId }, { mid }, or nested
// under a full message object. One extractor for all of them
// so no spelling can silently produce an empty messageID
// (the live _bump failure: reply present, id unread, usage
// text answered).
function replyIdOf(value) {
  if (value == null) return "";
  if (typeof value === "string" || typeof value === "number") return String(value);
  if (typeof value === "object") {
    return firstString(
      value.id,
      value.messageId,
      value.messageID,
      value.message_id,
      value.mid,
      value.messageMetadata && value.messageMetadata.messageId,
      value.messageMetadata && value.messageMetadata.message_id,
      value.message && replyIdOf(value.message)
    );
  }
  return "";
}

function replyWrapOf(delta) {
  if (!delta || typeof delta !== "object") return {};
  const wrap =
    delta.deltaMessageReply ||
    delta.DeltaMessageReply ||
    delta.delta_message_reply ||
    delta.messageReplyWrap ||
    null;
  return wrap && typeof wrap === "object" ? wrap : {};
}

function normalizeMessageReply(delta) {
  const meta = delta.messageMetadata || {};
  const innerMsg = delta.message && typeof delta.message === "object" ? delta.message : {};
  // ZK v2.9.86: ClientPayload replies nest the quoted message
  // at deltaMessageReply.repliedToMessage (a full message
  // object with its own messageMetadata) or carry only
  // deltaMessageReply.replyToMessageId ({ id } or a string).
  // ZK v3.0.1: LS-originated replies bridged to Mercury can
  // instead ride a plain NewMessage delta with the reply
  // relation in replySourceId / replied_to_message / quoted
  // spellings. Read every known container; a string
  // candidate counts as the id itself.
  const replyWrap = replyWrapOf(delta);
  const candidates = [
    delta.messageReply,
    delta.replyToMessage,
    delta.repliedToMessage,
    delta.replyMessage,
    delta.quotedMessage,
    delta.quoted_message,
    delta.reply,
    delta.replied_to_message,
    meta.replyToMessage,
    meta.repliedToMessage,
    meta.quotedMessage,
    innerMsg.repliedToMessage,
    innerMsg.replyToMessage,
    innerMsg.quotedMessage,
    replyWrap.repliedToMessage,
    replyWrap.replyToMessage,
    replyWrap.quotedMessage,
    replyWrap.replied_to_message
  ];
  let reply = null;
  let stringReplyId = "";
  for (const c of candidates) {
    if (c && typeof c === "object") {
      // GraphQL history shape: replied_to_message wraps the
      // quoted message under .message.
      reply = c.message && typeof c.message === "object" && (c.message.messageMetadata || c.message.body != null || c.message.mid || c.message.message_id)
        ? c.message
        : c;
      break;
    }
    if (typeof c === "string" && c && !stringReplyId) stringReplyId = c;
  }
  const replyMetaEarly = (reply && reply.messageMetadata) || {};
  const replyId = firstString(
    reply && replyIdOf(reply),
    replyMetaEarly.messageId,
    replyMetaEarly.message_id,
    replyIdOf(replyWrap.replyToMessageId),
    replyIdOf(replyWrap.repliedToMessageId),
    replyIdOf(replyWrap.replyMessageId),
    replyIdOf(replyWrap.replySourceId),
    stringReplyId,
    replyIdOf(delta.repliedToMessageId),
    replyIdOf(delta.replyToMessageId),
    replyIdOf(delta.reply_to_message_id),
    replyIdOf(delta.replied_to_message_id),
    replyIdOf(delta.replySourceId),
    replyIdOf(delta.reply_source_id),
    replyIdOf(delta.replySourceID),
    replyIdOf(delta.quotedMessageId),
    replyIdOf(delta.quoted_message_id),
    replyIdOf(meta.repliedToMessageId),
    replyIdOf(meta.replyToMessageId),
    replyIdOf(meta.replySourceId),
    replyIdOf(meta.reply_source_id),
    replyIdOf(innerMsg.repliedToMessageId),
    replyIdOf(innerMsg.replyToMessageId),
    replyIdOf(innerMsg.replySourceId)
  );
  if (!reply && !replyId) return null;
  const replyMeta = (reply && reply.messageMetadata) || {};
  let attachments = [];
  if (reply) {
    const rawList = Array.isArray(reply.attachments)
      ? reply.attachments
      : reply.message && Array.isArray(reply.message.attachments)
        ? reply.message.attachments
        : reply.attachment && typeof reply.attachment === "object"
          ? [reply.attachment]
          : [];
    attachments = rawList.map(normalizeAttachment).filter(Boolean);
  }
  const replyThreadID = firstString(
    reply && extractThreadID(reply),
    extractThreadID(delta)
  );
  const body = replyBodyOf(reply);
  return {
    messageID: replyId,
    threadID: replyThreadID,
    senderID: firstString(
      reply && (reply.senderId || reply.senderID || reply.sender_id || reply.sender_fbid || reply.actorFbId || reply.actor_fbid),
      replyMeta.actorFbId,
      replyMeta.actor_fbid,
      reply && reply.from && reply.from.id,
      reply && reply.sender && reply.sender.id,
      reply && reply.message_sender && reply.message_sender.id,
      reply && reply.author
    ),
    body,
    attachments,
    mentions: reply
      ? normalizeMentions({ mentions: reply.mentions, data: reply.data, threadKey: replyMeta.threadKey }, body)
      : {},
    isGroup: reply ? computeIsGroup(reply, replyThreadID, "", []) : computeIsGroup(delta, replyThreadID, "", []),
    timestamp: toMsTimestamp(
      reply && reply.timestamp != null ? reply.timestamp : replyMeta.timestamp
    )
  };
}

// ---------------- delta builders ----------------

function messageEvent(delta, base) {
  const body =
    typeof delta.body === "string"
      ? delta.body
      : delta.message && typeof delta.message.text === "string"
        ? delta.message.text
        : typeof delta.text === "string"
          ? delta.text
          : typeof delta.messageText === "string"
            ? delta.messageText
            : "";
  const messageReply = normalizeMessageReply(delta);
  const event = {
    type: messageReply ? "message_reply" : "message",
    senderID: base.senderID,
    body,
    threadID: base.threadID,
    messageID: extractMessageID(delta),
    attachments: normalizeAttachments(delta),
    mentions: normalizeMentions(delta, body),
    timestamp: base.timestamp,
    isGroup: base.isGroup,
    participantIDs: base.participantIDs,
    isUnread: true
  };
  const offlineId = extractOfflineThreadingId(delta);
  if (offlineId) event.offlineThreadingId = offlineId;
  if (messageReply) {
    event.messageReply = messageReply;
    // ZK v3.0.1: flat accessor so consumers (bump, onReply
    // routing) never depend on one nested spelling.
    if (messageReply.messageID) event.replyToMessageId = messageReply.messageID;
  }
  return event;
}

function mapReaction(raw) {
  if (raw == null) return "";
  if (typeof raw === "object") {
    return mapReaction(raw.emoji || raw.reaction || raw.id || raw.reactionId || "");
  }
  const text = String(raw).trim();
  if (/^\d+$/.test(text)) {
    return REACTION_BY_ID[Number(text)] || "";
  }
  return text;
}

function reactionEvent(delta, base) {
  const rawReaction =
    delta.reaction != null
      ? delta.reaction
      : delta.reactionEmoji != null
        ? delta.reactionEmoji
        : delta.emoji != null
          ? delta.emoji
          : delta.reactionId != null
            ? delta.reactionId
            : delta.reaction_id;
  // ZK v2.9.88: Mercury reaction deltas carry TWO ids —
  // userId is the REACTOR and senderId is the reacted
  // message's AUTHOR (senderId 0 = reactor is the author).
  // The old code collapsed both to base.senderID, which
  // extractSenderID fills from senderId (the author), so
  // userID named the author: the handler computed the
  // reactor's role from the bot itself and admin 😡-unsend
  // could never trigger. Keep the legacy contract:
  // userID = reactor, senderID = author.
  const reactorID = firstString(delta.userId, delta.userID, delta.actorFbId, delta.reactorId);
  const authorRaw = firstString(delta.senderId, delta.senderID, delta.authorId, delta.messageSenderId);
  const authorID = authorRaw && authorRaw !== "0" ? authorRaw : reactorID;
  const userID = reactorID || authorID || base.senderID;
  const event = {
    type: "message_reaction",
    userID,
    senderID: authorID || userID,
    reaction: mapReaction(rawReaction),
    messageID: extractMessageID(delta),
    threadID: base.threadID,
    timestamp: base.timestamp,
    isGroup: base.isGroup,
    participantIDs: base.participantIDs
  };
  const numeric = toNumberOrNull(rawReaction);
  if (numeric != null && /^\d+$/.test(String(rawReaction).trim())) {
    event.reactionID = numeric;
  }
  return event;
}

function unsendEvent(delta, base) {
  return {
    type: "message_unsend",
    senderID: base.senderID,
    messageID: firstString(
      delta.deletedMessageId,
      delta.deleted_message_id,
      extractMessageID(delta)
    ),
    threadID: base.threadID,
    timestamp: base.timestamp,
    isGroup: base.isGroup,
    participantIDs: base.participantIDs
  };
}

function receiptEvent(delta, base, receiptType) {
  const userID = firstString(base.senderID, delta.userId, delta.userID);
  const event = {
    type: "read_receipt",
    threadID: base.threadID,
    userID,
    senderID: userID,
    timestamp: base.timestamp,
    receiptType,
    isGroup: base.isGroup,
    participantIDs: base.participantIDs
  };
  const messageID = extractMessageID(delta);
  if (messageID) event.messageID = messageID;
  return event;
}

function typingEventFromDelta(delta, base) {
  const rawState =
    delta.isTyping != null
      ? delta.isTyping
      : delta.is_typing != null
        ? delta.is_typing
        : delta.state != null
          ? delta.state
          : delta.typingState;
  const isTyping = rawState === true || rawState === 1 || rawState === "1";
  return {
    type: "typ",
    threadID: base.threadID,
    senderID: base.senderID,
    userID: base.senderID,
    isTyping,
    timestamp: base.timestamp,
    isGroup: base.isGroup,
    participantIDs: base.participantIDs
  };
}

function presenceEventFromDelta(delta, base) {
  const userID = firstString(base.senderID, delta.userId, delta.userID, delta.uid);
  const statuses =
    delta.statuses != null
      ? delta.statuses
      : delta.presence != null
        ? delta.presence
        : delta.status != null
          ? delta.status
          : delta;
  return {
    type: "presence",
    userID,
    senderID: userID,
    statuses,
    presence: statuses,
    timestamp: base.timestamp
  };
}

function logEvent(base, logMessageType, logMessageData) {
  // ZK v2.9.88: carry messageID + logMessageBody like the
  // legacy formatDeltaEvent contract (log consumers and
  // dedupe key off them).
  return {
    type: "event",
    threadID: base.threadID,
    messageID: base.messageID || "",
    author: base.senderID,
    senderID: base.senderID,
    logMessageType,
    logMessageData: logMessageData || {},
    logMessageBody: base.adminText || "",
    timestamp: base.timestamp,
    isGroup: base.isGroup,
    participantIDs: base.participantIDs
  };
}

function addedParticipantsOf(delta) {
  // ZK v2.9.88: delta.participants is the FULL thread list
  // on ParticipantsAdded deltas — using it as the added
  // list would welcome the whole group. Only added-*
  // spellings (plus the AdminTextMessage untypedData
  // payload) count as newly added members.
  const untyped = (delta.untypedData && typeof delta.untypedData === "object")
    ? delta.untypedData
    : {};
  const sources = [
    delta.addedParticipants,
    delta.participantsAdded,
    delta.addedParticipantIds,
    delta.added_participants,
    untyped.addedParticipants,
    untyped.added_participants,
    untyped.participantsAdded
  ];
  for (const src of sources) {
    if (Array.isArray(src) && src.length) {
      const mapped = src
        .map((item) => {
          const userFbId = participantIdOf(item);
          if (!userFbId) return null;
          const fullName =
            item && typeof item === "object"
              ? firstString(item.fullName, item.name, item.full_name)
              : "";
          return { userFbId, fullName };
        })
        .filter(Boolean);
      if (mapped.length) return mapped;
    }
  }
  const single = firstString(
    delta.participantId,
    delta.addedParticipantId,
    untyped.participantId,
    untyped.participant_id,
    untyped.addedParticipantId,
    delta.userId
  );
  if (single) return [{ userFbId: single, fullName: firstString(delta.fullName, delta.name, untyped.fullName, untyped.name) }];
  return [];
}

function leftParticipantOf(delta, base) {
  return firstString(
    delta.leftParticipantFbId,
    delta.left_participant_fbid,
    delta.removedParticipantId,
    delta.removed_participant_id,
    delta.participantId,
    delta.participant_id,
    delta.userId,
    base.senderID
  );
}

function adminEventOf(delta) {
  const raw = String(
    delta.adminEvent || delta.admin_event || delta.action || delta.ADMIN_EVENT || ""
  ).toLowerCase();
  if (raw.includes("remove") || raw.includes("demote") || raw.includes("revoke")) {
    return "remove_admin";
  }
  return "add_admin";
}

function adminTargetOf(delta) {
  return firstString(
    delta.targetId,
    delta.TARGET_ID,
    delta.target_id,
    delta.adminId,
    delta.participantId,
    delta.participant_id,
    delta.userId
  );
}

const SENSITIVE_KEY = /token|cookie|dtsg|password|passwd|secret|access_token|session|appstate|app_state/i;

function sanitizeValue(value, depth) {
  if (value == null) return value;
  if (typeof value === "string") {
    return zkErrors ? zkErrors.redactSecrets(value) : value;
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (depth > 3) return undefined;
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((item) => sanitizeValue(item, depth + 1));
  }
  if (typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value)) {
      if (SENSITIVE_KEY.test(key)) continue;
      const v = sanitizeValue(value[key], depth + 1);
      if (v !== undefined) out[key] = v;
    }
    return out;
  }
  return undefined;
}

function adminTextEvent(delta, base) {
  const meta = delta.messageMetadata || {};
  // ZK v2.9.88: the real AdminTextMessage delta carries the
  // kind in delta.type (change_thread_theme /
  // change_thread_nickname / change_thread_icon /
  // change_thread_admins / ...) and the payload in
  // delta.untypedData ({theme_id} / {participant_id,
  // nickname} / {ADMIN_EVENT, TARGET_ID} / {thread_icon}).
  // The old code read neither, so every admin-text log event
  // shipped empty fields and autoUpdateInfoThread wrote
  // blanks. Classify by delta.type first, prose second, and
  // read payload fields from untypedData (delta-level
  // spellings kept as fallbacks).
  const untyped = (delta.untypedData && typeof delta.untypedData === "object")
    ? delta.untypedData
    : {};
  const adminTextType = String(
    delta.type ||
      delta.adminTextType ||
      delta.admin_text_type ||
      (delta.adminText && delta.adminText.type) ||
      meta.adminTextType ||
      ""
  ).toLowerCase();
  const text = firstString(
    delta.adminText && delta.adminText.text,
    delta.text,
    delta.body,
    meta.adminText,
    delta.adminTextMessage
  );
  const hay = `${adminTextType} ${String(text).toLowerCase()}`;
  const pick = (...values) => firstString(...values);

  // Nickname first: "nickname" contains "name".
  if (hay.includes("nickname")) {
    return logEvent(base, "log:user-nickname", {
      participant_id: pick(
        untyped.participant_id,
        untyped.participantId,
        delta.participantId,
        delta.participant_id,
        delta.targetId,
        delta.userId
      ),
      nickname: pick(untyped.nickname, delta.nickname, delta.newNickname)
    });
  }
  if (hay.includes("color") || hay.includes("theme")) {
    return logEvent(base, "log:thread-color", {
      theme_id: pick(
        untyped.theme_id,
        untyped.themeId,
        delta.themeId,
        delta.theme_id,
        delta.color,
        delta.threadColor
      )
    });
  }
  if (hay.includes("icon") || hay.includes("emoji") || hay.includes("quick_reaction")) {
    return logEvent(base, "log:thread-icon", {
      thread_icon: pick(
        untyped.thread_icon,
        untyped.threadIcon,
        delta.threadIcon,
        delta.thread_icon,
        delta.emoji,
        delta.icon
      )
    });
  }
  if (hay.includes("admin")) {
    return logEvent(base, "log:thread-admins", {
      ADMIN_EVENT: pick(untyped.ADMIN_EVENT, untyped.admin_event) ||
        (hay.includes("remove") || hay.includes("demote") ? "remove_admin" : "add_admin"),
      TARGET_ID: pick(untyped.TARGET_ID, untyped.target_id, adminTargetOf(delta))
    });
  }
  if (hay.includes("image") || hay.includes("photo") || hay.includes("picture")) {
    return logEvent(base, "log:thread-image", {
      url: pick(untyped.url, delta.url, delta.imageUrl, delta.threadImageUrl, delta.photoUrl)
    });
  }
  if (hay.includes("name") || hay.includes("title")) {
    return logEvent(base, "log:thread-name", {
      name: pick(untyped.name, delta.name, delta.threadName, delta.newName, delta.title, text)
    });
  }
  if (hay.includes("joined") || hay.includes("added")) {
    return logEvent(base, "log:subscribe", { addedParticipants: addedParticipantsOf(delta) });
  }
  if (hay.includes("left") || hay.includes("removed")) {
    return logEvent(base, "log:unsubscribe", {
      leftParticipantFbId: leftParticipantOf(delta, base)
    });
  }
  if (hay.includes("poll")) {
    return logEvent(base, "log:thread-poll", sanitizeValue(untyped, 0) || {});
  }
  if (hay.includes("approval_mode")) {
    return logEvent(base, "log:thread-approval-mode", sanitizeValue(untyped, 0) || {});
  }
  if (hay.includes("call")) {
    return logEvent(base, "log:thread-call", sanitizeValue(untyped, 0) || {});
  }
  const data = sanitizeValue(untyped, 0) || {};
  if (adminTextType) data.adminTextType = adminTextType;
  if (text) data.text = zkErrors ? zkErrors.redactSecrets(text) : text;
  return logEvent(base, "log:admin-text", data);
}

function parseDelta(delta, session) {
  if (!delta || typeof delta !== "object" || Array.isArray(delta)) return null;
  // ZK v2.9.86: ClientPayload inner deltas arrive wrapped
  // (deltaMessageReply / deltaMessageReaction / ...). Route
  // them through the wrapper parser so their nested
  // threadKey/messageMetadata shapes normalize correctly.
  if (
    delta.deltaMessageReply ||
    delta.DeltaMessageReply ||
    delta.delta_message_reply ||
    delta.deltaMessageReaction ||
    delta.deltaRecallMessageData ||
    delta.deltaRemoveMessage ||
    delta.deltaMessageEdit
  ) {
    return parseClientDelta(delta);
  }
  const cls = deltaClass(delta);
  const base = baseFields(delta);
  const has = (...subs) => subs.some((s) => cls.includes(s));

  if (has("admintext", "admin_text", "adminmessage")) return adminTextEvent(delta, base);
  if (has("reaction")) return reactionEvent(delta, base);
  if (has("recall", "unsend", "deletemessage", "delete_message", "messagedelete")) {
    return unsendEvent(delta, base);
  }
  if (has("deliveryreceipt", "delivery_receipt", "delivered")) {
    return receiptEvent(delta, base, "delivery");
  }
  if (has("readreceipt", "read_receipt", "markread", "messageread", "readstate")) {
    return receiptEvent(delta, base, "read");
  }
  if (has("typing")) return typingEventFromDelta(delta, base);
  if (has("presence")) return presenceEventFromDelta(delta, base);
  if (has("threadname", "thread_name", "titlechange", "threadtitle", "changethreadtitle")) {
    return logEvent(base, "log:thread-name", {
      name: firstString(delta.name, delta.threadName, delta.newName, delta.title, delta.newThreadName)
    });
  }
  if (has("threadimage", "thread_image", "threadphoto", "groupimage", "threadpicture")) {
    return logEvent(base, "log:thread-image", {
      url: firstString(delta.url, delta.imageUrl, delta.threadImageUrl, delta.photoUrl, delta.image && delta.image.url)
    });
  }
  if (has("threadicon", "thread_icon", "threademoji", "emoji", "icon")) {
    return logEvent(base, "log:thread-icon", {
      thread_icon: firstString(delta.threadIcon, delta.thread_icon, delta.emoji, delta.icon)
    });
  }
  if (has("threadcolor", "thread_color", "theme", "color")) {
    return logEvent(base, "log:thread-color", {
      theme_id: firstString(delta.themeId, delta.theme_id, delta.color, delta.threadColor)
    });
  }
  if (has("nickname")) {
    return logEvent(base, "log:user-nickname", {
      participant_id: firstString(
        delta.participantId,
        delta.participant_id,
        delta.targetId,
        delta.userId
      ),
      nickname: firstString(delta.nickname, delta.newNickname)
    });
  }
  if (has("approvalqueue", "approval", "joinrequest", "join_request")) {
    // Legacy ApprovalQueue shape: { approvalQueue: { action,
    // recipientFbId, requestSource, ...messageMetadata } }.
    return logEvent(base, "log:approval-queue", {
      approvalQueue: {
        action: firstString(delta.action),
        recipientFbId: firstString(delta.recipientFbId, delta.recipient_fbid),
        requestSource: firstString(delta.requestSource, delta.request_source)
      }
    });
  }
  // Unsubscribe before subscribe: "unsubscribe" contains "subscribe".
  if (
    has(
      "unsubscribe",
      "participantleftgroupthread",
      "participantremoved",
      "removedparticipant",
      "participantleft",
      "userleft",
      "leftthread",
      "removeuser",
      "kick"
    )
  ) {
    return logEvent(base, "log:unsubscribe", {
      leftParticipantFbId: leftParticipantOf(delta, base)
    });
  }
  // ZK v2.9.88: the real join class is
  // "ParticipantsAddedToGroupThread" — lowercased it holds
  // "participantsadded", which none of the old substrings
  // matched ("participantadded" needs the s-less spelling),
  // so member-add deltas normalized to null and welcome
  // never fired.
  if (has("subscribe", "participantsadded", "participantadded", "addedparticipant", "addparticipant", "addedtogroup", "userjoined", "joined")) {
    return logEvent(base, "log:subscribe", { addedParticipants: addedParticipantsOf(delta) });
  }
  if (has("threadadmin", "admin")) {
    return logEvent(base, "log:thread-admins", {
      ADMIN_EVENT: adminEventOf(delta),
      TARGET_ID: adminTargetOf(delta)
    });
  }
  if (has("newmessage", "message")) return messageEvent(delta, base);

  // Field-shape fallbacks for class-less deltas.
  if (delta.reaction != null || delta.reactionId != null) return reactionEvent(delta, base);
  if (delta.isTyping != null || delta.is_typing != null) return typingEventFromDelta(delta, base);
  if (delta.body != null || delta.messageId != null || delta.message_id != null) {
    return messageEvent(delta, base);
  }
  return null;
}

// ---------------- ClientPayload inner deltas ----------------

// ZK v2.9.86: reactions, unsends, edits and replies do not
// arrive as classic class deltas — they ride inside a
// ClientPayload delta whose payload is a JSON document
// ({ deltas: [...] }) encoded as an array of char codes.
// Each inner delta wraps its data (deltaMessageReply.message,
// deltaMessageReaction.threadKey, ...). These parsers unwrap
// them into the same GoatBot event shapes as classic deltas.

function decodeClientPayload(payload) {
  try {
    if (Array.isArray(payload)) {
      let text = "";
      const CHUNK = 8192;
      for (let i = 0; i < payload.length; i += CHUNK) {
        text += String.fromCharCode.apply(null, payload.slice(i, i + CHUNK));
      }
      return JSON.parse(text);
    }
    if (typeof payload === "string") {
      try {
        return JSON.parse(payload);
      } catch (_) {
        return JSON.parse(Buffer.from(payload, "base64").toString("utf8"));
      }
    }
    if (payload && typeof payload === "object") return payload;
  } catch (_) {
    return null;
  }
  return null;
}

function parseClientDelta(d) {
  if (!d || typeof d !== "object") return null;

  const replyWrap = replyWrapOf(d);
  if (Object.keys(replyWrap).length) {
    const wrap = replyWrap;
    // ZK v3.0.1: wrap.message is the classic container, but
    // a wrap carrying body/messageMetadata at its own level
    // must still produce the reply event instead of being
    // dropped (a dropped reply delta leaves only the plain
    // NewMessage twin, which reads as "no reply").
    const msg = wrap.message && typeof wrap.message === "object"
      ? wrap.message
      : {
          body: wrap.body,
          attachments: wrap.attachments,
          participants: wrap.participants,
          data: wrap.data,
          messageMetadata: wrap.messageMetadata
        };
    const delta = { ...msg, deltaMessageReply: wrap };
    const base = baseFields(delta);
    const event = messageEvent(delta, base);
    event.type = "message_reply";
    if (!event.messageReply || !event.messageReply.messageID) {
      const rid = firstString(
        replyIdOf(wrap.replyToMessageId),
        replyIdOf(wrap.repliedToMessageId),
        replyIdOf(wrap.replyMessageId),
        replyIdOf(wrap.replySourceId),
        replyIdOf(wrap.repliedToMessage),
        replyIdOf(wrap.replyToMessage)
      );
      if (!event.messageReply) {
        event.messageReply = {
          messageID: rid,
          threadID: base.threadID,
          senderID: "",
          body: "",
          attachments: [],
          mentions: {},
          isGroup: base.isGroup,
          timestamp: base.timestamp
        };
      } else if (rid) {
        event.messageReply.messageID = rid;
      }
      if (event.messageReply.messageID) event.replyToMessageId = event.messageReply.messageID;
    }
    return event;
  }

  if (d.deltaMessageReaction && typeof d.deltaMessageReaction === "object") {
    const r = d.deltaMessageReaction;
    const delta = {
      class: "MessageReaction",
      threadKey: r.threadKey,
      messageId: r.messageId,
      reaction: r.reaction,
      senderId: r.senderId,
      userId: r.userId,
      timestamp: r.timestamp
    };
    return reactionEvent(delta, baseFields(delta));
  }

  if (d.deltaRecallMessageData || d.deltaRemoveMessage) {
    const r = d.deltaRecallMessageData || d.deltaRemoveMessage;
    if (!r || typeof r !== "object") return null;
    const delta = {
      class: "RecallMessageData",
      threadKey: r.threadKey,
      messageID: r.messageID || r.messageId,
      senderID: r.senderID || r.senderId,
      timestamp: r.timestamp,
      deletionTimestamp: r.deletionTimestamp
    };
    return unsendEvent(delta, baseFields(delta));
  }

  if (d.deltaMessageEdit && typeof d.deltaMessageEdit === "object") {
    const e = d.deltaMessageEdit;
    const base = baseFields({
      threadKey: e.threadKey,
      senderId: e.senderId,
      timestamp: e.timestamp
    });
    return {
      type: "message_edit",
      threadID: base.threadID,
      messageID: firstString(e.messageId, e.messageID),
      senderID: base.senderID,
      body: typeof e.body === "string" ? e.body : "",
      timestamp: base.timestamp,
      isGroup: base.isGroup,
      participantIDs: []
    };
  }

  // Inner delta already in classic shape.
  return parseDelta(d);
}

function parseDeltaEvents(delta, session) {
  if (delta && deltaClass(delta) === "clientpayload") {
    const inner = decodeClientPayload(delta.payload);
    const list = inner && Array.isArray(inner.deltas) ? inner.deltas : [];
    return list.map((d) => parseClientDelta(d)).filter(Boolean);
  }
  const event = parseDelta(delta, session);
  return event ? [event] : [];
}

// ---------------- topic payloads ----------------

function parseJsonPayload(payload) {
  if (payload == null) return null;
  if (typeof payload === "object" && !Buffer.isBuffer(payload)) return payload;
  const text = Buffer.isBuffer(payload) ? payload.toString("utf8") : String(payload);
  try {
    return JSON.parse(text);
  } catch (_) {
    return null;
  }
}

function deltasOf(data) {
  if (!data || typeof data !== "object") return [];
  if (Array.isArray(data.deltas)) return data.deltas;
  if (data.delta && typeof data.delta === "object") return [data.delta];
  if (Array.isArray(data)) return data;
  if (data.class || data.deltaClass || data.type) return [data];
  return [];
}

function typingEvents(data) {
  const items = Array.isArray(data) ? data : [data];
  const out = [];
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const key = item.threadKey || item.thread_key || {};
    const threadID = firstString(
      item.thread_id,
      item.threadId,
      item.threadID,
      key.threadFbId,
      key.thread_fbid,
      key.otherUserFbId,
      key.other_user_id
    );
    const senderID = firstString(
      item.sender_fbid,
      item.senderId,
      item.senderID,
      item.userId,
      item.uid,
      item.actorFbId
    );
    if (!threadID && !senderID) continue;
    const state = item.state != null ? item.state : item.is_typing != null ? item.is_typing : item.isTyping;
    const isTyping = state === 1 || state === "1" || state === true;
    out.push({
      type: "typ",
      threadID,
      senderID,
      userID: senderID,
      isTyping,
      timestamp: toMsTimestamp(item.timestamp != null ? item.timestamp : item.ts),
      isGroup: Boolean(threadID && senderID && threadID !== senderID),
      participantIDs: []
    });
  }
  return out;
}

function presenceEvents(data) {
  let list = [];
  if (Array.isArray(data)) list = data;
  else if (data && typeof data === "object") {
    if (Array.isArray(data.presence)) list = data.presence;
    else if (Array.isArray(data.orca_presence)) list = data.orca_presence;
    else if (Array.isArray(data.data)) list = data.data;
    else if (Array.isArray(data.users)) list = data.users;
    else if (Array.isArray(data.statuses)) list = data.statuses;
    else list = [data];
  }
  const out = [];
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const userID = firstString(item.u, item.uid, item.userId, item.userID, item.id, item.fbid);
    if (!userID) continue;
    const statuses =
      item.statuses != null
        ? item.statuses
        : item.presence != null
          ? item.presence
          : item.p != null
            ? item.p
            : item.status != null
              ? item.status
              : item;
    out.push({
      type: "presence",
      userID,
      senderID: userID,
      statuses,
      presence: statuses,
      timestamp: toMsTimestamp(item.timestamp != null ? item.timestamp : item.t)
    });
  }
  return out;
}

// ZK v3.0.1: one reply message can reach the sync queue as
// TWO deltas in one frame — a plain NewMessage (the message
// itself) plus a ClientPayload deltaMessageReply (its reply
// relation). Delivering both makes handlers run the command
// twice, once with no messageReply (the live _bump usage
// answer). Merge same-messageID message events within a
// batch into ONE event, keeping the reply relation and the
// richer fields.
function mergeMessageEvents(events) {
  const out = [];
  const byMessageID = new Map();
  for (const event of events) {
    if (!event || (event.type !== "message" && event.type !== "message_reply") || !event.messageID) {
      out.push(event);
      continue;
    }
    const existing = byMessageID.get(event.messageID);
    if (!existing) {
      byMessageID.set(event.messageID, event);
      out.push(event);
      continue;
    }
    const richer = event.messageReply && event.messageReply.messageID
      ? event
      : existing.messageReply && existing.messageReply.messageID
        ? existing
        : event;
    const other = richer === event ? existing : event;
    if (!richer.body && other.body) richer.body = other.body;
    if ((!richer.attachments || !richer.attachments.length) && other.attachments && other.attachments.length) {
      richer.attachments = other.attachments;
    }
    if ((!richer.participantIDs || !richer.participantIDs.length) && other.participantIDs && other.participantIDs.length) {
      richer.participantIDs = other.participantIDs;
    }
    if (richer.messageReply && richer.messageReply.messageID) {
      richer.type = "message_reply";
      richer.replyToMessageId = richer.messageReply.messageID;
    }
    if (richer !== existing) {
      const idx = out.indexOf(existing);
      if (idx >= 0) out[idx] = richer;
      byMessageID.set(event.messageID, richer);
    }
  }
  return out;
}

function parseMqttPayload(topic, payload, session) {
  const data = parseJsonPayload(payload);
  if (data == null) return [];
  const t = String(topic || "");
  if (t === "/t_typ" || t === "/thread_typing") return typingEvents(data);
  if (t === "/orca_presence" || t === "/t_p") return presenceEvents(data);
  if (t === "/t_ms" || t === "/t_sr") {
    return mergeMessageEvents(deltasOf(data).flatMap((delta) => parseDeltaEvents(delta, session)));
  }
  // Unknown topic: still surface deltas if the payload carries them.
  const deltas = deltasOf(data);
  if (deltas.length) {
    return mergeMessageEvents(deltas.flatMap((delta) => parseDeltaEvents(delta, session)));
  }
  return [];
}

module.exports = {
  parseMqttPayload,
  parseDelta,
  parseDeltaEvents,
  parseClientDelta,
  decodeClientPayload,
  extractThreadID,
  normalizeAttachment,
  normalizeMentions,
  normalizeMessageReply,
  replyIdOf,
  mergeMessageEvents,
  REACTION_BY_ID
};
