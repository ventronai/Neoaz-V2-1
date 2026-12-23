"use strict";

/**
 * FCA ZK engine (original, by ZK Zihad) — outbound messaging.
 *
 * Send paths:
 *   LS    Lightspeed label-46 task via /ls_req (mqtt.js
 *         publishLsTask, v2.9.37) — the native wire: send_type
 *         1 text, 2 sticker, 3 media, text_effect_id + power-up
 *         fields, mention_data, reply_metadata. A task rejection
 *         or ack timeout falls back to the legacy MQTT path with
 *         the SAME otid (server dedupe); auth/checkpoint/
 *         rate-limit verdicts never fall back.
 *   MQTT  publish /send_message2 and wait for the ack (mqtt.js
 *         waitForAck, 12s). An ack timeout throws so the zkEngine
 *         adapter can make its single HTTP fallback attempt.
 *   HTTP  POST /messaging/send/ (OldMessage / zkSendHttp) — used
 *         directly when MQTT is not connected, and by the adapter
 *         after an MQTT failure.
 *
 * Attachments are uploaded first (uploadAttachment) and referenced
 * by id. Text effects go through ../src/zkTextEffects: the LS,
 * MQTT and HTTP payloads carry text_effect_id plus the captured
 * power-up fields (power_up_style + metadata_dataclass.power_up)
 * for the verified ids 1-4. Generic avatar_*
 * effect names still resolve to no effect here and send
 * plain, so the removed _effect surface stays removed.
 *
 * All public methods use the callback/promise duality: pass a
 * callback or await the returned promise.
 */

const fs = require("fs");
const path = require("path");
const zkErrors = require("../src/zkErrors");
const { getTextEffectId, getEffectInfo, getPowerUpFields, resolveEffectInfo } = require("../src/zkTextEffects");

const SEND_URL = "https://www.facebook.com/messaging/send/";
// v2.9.94: the proven legacy upload wire (fb-chat-api/src/
// sendMessage.js + uploadAttachment.js, the route that
// delivered media on legacy/nx) posts to the upload host —
// not www — with the file under field "upload_1024" plus
// voice_clip=true. FCA ZK posted to www with field "file"
// and no voice_clip: Facebook answered every upload with
// no attachment id (live 2026-12-20 22:12 +06, 6/6).
const UPLOAD_URL = "https://upload.facebook.com/ajax/mercury/upload.php";
const UPLOAD_FILE_FIELD = "upload_1024";
const TYPING_URL = "https://www.facebook.com/ajax/messaging/typ.php";
const MQTT_SEND_TOPIC = "/send_message2";
const MQTT_TYPING_TOPIC = "/thread_typing";
// ZK v2.9.37: Lightspeed native send (label-46 SendMessageTask)
// and typing signal (type-4 envelope, label 3) constants —
// public protocol facts, same values the music/avatar cores use.
const LS_SEND_LABEL = "46";
const LS_SEND_VERSION_ID = "24804310205905615";
const LS_SEND_SOURCE = 2097153;
const LS_TYPING_APP_ID = "772021112871879";
const LS_TYPING_VERSION = "8965252033599983";
const ACK_TIMEOUT_MS = 12000;
const MAX_STREAM_BYTES = 100 * 1024 * 1024;

const EMOJI_SIZES = { small: "1", medium: "2", large: "3" };

let extToMime = null;
function mimeForFilename(filename) {
  const ext = String(filename || "").split(".").pop().toLowerCase();
  if (!ext || ext === String(filename || "").toLowerCase()) return "application/octet-stream";
  if (!extToMime) {
    extToMime = {};
    try {
      const db = require("mime-db");
      for (const mime of Object.keys(db)) {
        const entry = db[mime];
        if (entry && Array.isArray(entry.extensions)) {
          for (const e of entry.extensions) {
            if (!extToMime[e]) extToMime[e] = mime;
          }
        }
      }
    } catch (_) {
      extToMime = {};
    }
  }
  return extToMime[ext] || "application/octet-stream";
}

function validationError(message) {
  const err = new Error(message);
  err.zkErrorClass = "validation";
  return err;
}

function classifiedError(err) {
  if (err && typeof err === "object" && !err.zkErrorClass) {
    try {
      err.zkErrorClass = zkErrors.classifyError(err).class;
    } catch (_) {
      /* frozen error object */
    }
  }
  if (
    err &&
    typeof err === "object" &&
    (err.zkErrorClass === "auth" || err.zkErrorClass === "checkpoint")
  ) {
    zkErrors.setSessionState("dead", err.zkErrorClass);
  }
  return err;
}

function dual(promise, callback) {
  if (typeof callback === "function") {
    promise.then((v) => callback(null, v), (e) => callback(e));
  }
  return promise;
}

function generateOfflineThreadingId() {
  // 64-bit id: millisecond timestamp in the high bits, random low bits.
  const high = BigInt(Date.now()) << 22n;
  const low = BigInt(Math.floor(Math.random() * 4194304));
  return String(high | low);
}

function createSender(session, http, graphql, getMqtt, deps = {}) {
  // graphql is part of the factory contract; the send paths below
  // are MQTT + Mercury HTTP and do not need it today.
  void graphql;

  function mqttOf() {
    try {
      if (typeof getMqtt === "function") return getMqtt() || null;
      return getMqtt || null;
    } catch (_) {
      return null;
    }
  }

  function mqttConnected(mqtt) {
    if (!mqtt) return false;
    try {
      if (typeof mqtt.isConnected === "function") return mqtt.isConnected() === true;
      if (typeof mqtt.isMqttConnected === "function") return mqtt.isMqttConnected() === true;
      if (typeof mqtt.connected === "boolean") return mqtt.connected;
    } catch (_) {
      return false;
    }
    return false;
  }

  // ---------- Part A http compatibility ----------

  // Session-shaped keys that must never leak into a form body if a
  // builder is called with the wrong argument convention.
  const SESSION_FORM_KEYS = [
    "jar", "options", "deps", "setOptions", "getAppState", "getCurrentUserID",
    "keyNames", "syncIdentityFromJar", "requestCounter", "userID", "iUserID",
    "clientID", "sessionId", "mqttEndpoint", "region", "irisSeqId",
    "fbDtsg", "lsd", "spinR", "spinT"
  ];

  function callCommonFormBuilder(builder, extra) {
    // Part A's client exposes a session-bound buildCommonForm(extra);
    // the module-level builder is buildCommonForm(session, extra).
    // Arity distinguishes them; extra is merged again by the caller.
    const form = builder.length >= 2 ? builder(session, {}) : builder({});
    return form && typeof form === "object" ? form : null;
  }

  function commonForm(extra) {
    const fields = extra || {};
    let form = null;
    const builder =
      (http && typeof http.buildCommonForm === "function" && http.buildCommonForm) ||
      (deps && deps.buildCommonForm) ||
      null;
    if (builder) {
      try {
        form = callCommonFormBuilder(builder, fields);
      } catch (_) {
        form = null;
      }
    }
    if (!form) {
      try {
        const httpModule = require("./http");
        if (typeof httpModule.buildCommonForm === "function") {
          form = httpModule.buildCommonForm(session, {});
        }
      } catch (_) {
        /* fall through to the local builder */
      }
    }
    if (!form || typeof form !== "object") {
      const userID =
        session && typeof session.getCurrentUserID === "function"
          ? session.getCurrentUserID()
          : (session && session.userID) || "";
      form = {
        __user: userID || "",
        __a: "1",
        fb_dtsg: (session && session.fbDtsg) || "",
        lsd: (session && session.lsd) || "",
        __spin_r: (session && session.spinR) || "",
        __spin_b: "trunk",
        __spin_t: String(Math.floor(Date.now() / 1000))
      };
      if (form.fb_dtsg) {
        let sum = 0;
        const dtsg = String(form.fb_dtsg);
        for (let i = 0; i < dtsg.length; i++) sum += dtsg.charCodeAt(i);
        form.jazoest = `2${sum}`;
      }
    }
    const out = { ...form };
    for (const key of SESSION_FORM_KEYS) delete out[key];
    return { ...out, ...fields };
  }

  function parseResponseJson(text) {
    if (http && typeof http.parseFacebookJson === "function") {
      return http.parseFacebookJson(text);
    }
    try {
      const httpModule = require("./http");
      if (typeof httpModule.parseFacebookJson === "function") {
        return httpModule.parseFacebookJson(text);
      }
    } catch (_) {
      /* local parse below */
    }
    let body = String(text || "").trim();
    while (body.startsWith("for(;;);")) body = body.slice("for(;;);".length).trim();
    if (!body) return null;
    return JSON.parse(body);
  }

  // v2.9.95: deep Facebook-error search. Live 2026-12-20
  // 22:38 +06 (v2.9.94 legacy wire) the upload response
  // carried keys __ar,rid,payload,lid — a payload existed
  // but the shallow parser (root + payload.error only)
  // found neither an id nor an error, so the failure was
  // undiagnosable. Search the whole response tree for
  // strong error signals: numeric error/errorCode/code,
  // errors[] entries, error objects, errorDescription/
  // errorSummary/error_description. A bare message/title
  // is only a weak candidate (diagnostics, never thrown
  // on its own — successful responses carry message
  // fields too).
  function deepFindFbError(parsed) {
    if (!parsed || typeof parsed !== "object") return null;
    const queue = [{ node: parsed, depth: 0 }];
    const seen = new Set();
    let nodes = 0;
    let weak = null;
    while (queue.length) {
      const { node, depth } = queue.shift();
      if (!node || typeof node !== "object" || seen.has(node) || depth > 6) continue;
      seen.add(node);
      if (++nodes > 800) break;
      if (Array.isArray(node)) {
        for (const item of node) queue.push({ node: item, depth: depth + 1 });
        continue;
      }
      if (Array.isArray(node.errors) && node.errors.length) {
        const first = node.errors[0] || {};
        const code =
          first.code != null && /^\d+$/.test(String(first.code)) ? Number(first.code) : null;
        const msg = sanitizeFbErrorText(first.message || first.summary || first.title || "");
        if (code != null || msg) return { code, message: msg || `Facebook error ${code}` };
      }
      if (node.error && typeof node.error === "object") {
        const e = node.error;
        const code = e.code != null && /^\d+$/.test(String(e.code)) ? Number(e.code) : null;
        const msg = sanitizeFbErrorText(
          e.message || e.errorDescription || e.errorSummary || e.title || ""
        );
        if (code != null || msg) return { code, message: msg || `Facebook error ${code}` };
      }
      const rawCode = node.error != null ? node.error : node.errorCode;
      const code =
        rawCode != null && /^\d+$/.test(String(rawCode)) && Number(rawCode) !== 0
          ? Number(rawCode)
          : null;
      const msg = sanitizeFbErrorText(
        node.errorDescription || node.errorSummary || node.error_description || ""
      );
      if (code != null) {
        return {
          code,
          message: msg || sanitizeFbErrorText(node.message || node.title || "") || `Facebook error ${code}`
        };
      }
      if (msg) return { code: null, message: msg };
      if (typeof node.error === "string" && node.error.trim()) {
        return { code: null, message: sanitizeFbErrorText(node.error) };
      }
      if (!weak) {
        const m = sanitizeFbErrorText(node.message || node.title || "");
        if (m) weak = { code: null, message: m, weak: true };
      }
      for (const key of Object.keys(node)) queue.push({ node: node[key], depth: depth + 1 });
    }
    return weak;
  }

  // v2.9.95: sanitized upload-response diagnostics for
  // the route=upload log line: the payload's key names
  // and the deepest error found (code + 120-char
  // message). Key names and FB error text only — never
  // ids, cookies or tokens.
  function payloadDiag(parsed) {
    if (!parsed || typeof parsed !== "object") {
      return { payloadKeys: "none", payloadError: "none" };
    }
    const payload =
      parsed.payload && typeof parsed.payload === "object" ? parsed.payload : parsed;
    const payloadKeys = Object.keys(payload).slice(0, 10).join(",") || "none";
    const found = deepFindFbError(parsed);
    const payloadError = found
      ? `${found.code != null ? found.code : "unknown"}:${found.message}`
      : "none";
    return { payloadKeys, payloadError };
  }

  function fbErrorFrom(parsed) {
    const found = deepFindFbError(parsed);
    if (!found || found.weak) return null;
    const err = new Error(found.message);
    if (found.code != null) {
      err.code = found.code;
      err.error = found.code;
    }
    // v2.9.95: keep the payload diagnostics on the thrown
    // error so the upload layer can log payloadKeys/
    // payloadError even though normalizeHttpResponse
    // throws before the upload parser sees the body.
    err.zkFbDiag = payloadDiag(parsed);
    return classifiedError(err);
  }

  function normalizeHttpResponse(res) {
    if (res == null) return null;
    if (typeof res === "string") {
      let parsed = null;
      try {
        parsed = parseResponseJson(res);
      } catch (_) {
        parsed = null;
      }
      const fbErr = fbErrorFrom(parsed);
      if (fbErr) throw fbErr;
      return parsed;
    }
    const status =
      typeof res.status === "number"
        ? res.status
        : typeof res.statusCode === "number"
          ? res.statusCode
          : null;
    let parsed = null;
    if (typeof res.json === "function") {
      try {
        parsed = res.json();
      } catch (_) {
        parsed = null;
      }
    } else if (res.json && typeof res.json === "object") {
      parsed = res.json;
    } else if (res.data && typeof res.data === "object") {
      parsed = res.data;
    } else {
      const text =
        typeof res.body === "string"
          ? res.body
          : typeof res.text === "string"
            ? res.text
            : Buffer.isBuffer(res.body)
              ? res.body.toString("utf8")
              : "";
      if (text) {
        try {
          parsed = parseResponseJson(text);
        } catch (_) {
          parsed = null;
        }
      }
    }
    const fbErr = fbErrorFrom(parsed);
    if (fbErr) throw fbErr;
    if (status != null && status >= 400) {
      const err = new Error(`HTTP ${status} from Facebook endpoint`);
      err.statusCode = status;
      throw classifiedError(err);
    }
    return parsed;
  }

  async function postForm(url, form) {
    if (!http || typeof http.postForm !== "function") {
      const err = new Error("HTTP layer unavailable (postForm missing)");
      err.zkErrorClass = "network";
      throw err;
    }
    try {
      const res = await http.postForm(url, form);
      return normalizeHttpResponse(res);
    } catch (err) {
      throw classifiedError(err);
    }
  }

  // v2.9.95: legacy postFormDataWithDefault merges the
  // defaults into BOTH the multipart form and the query
  // string (mergeWithDefaults(form) + mergeWithDefaults
  // (qs), each bumping __req). FCA ZK sent no query
  // string at all. Mirror the proven wire: form defaults
  // first, then a second defaults set as the QS
  // (__user/__req/__rev/__a/fb_dtsg/jazoest).
  function uploadUrlWithDefaults() {
    const qsForm = commonForm();
    const qs = new URLSearchParams();
    for (const key of ["__user", "__req", "__rev", "__a", "fb_dtsg", "jazoest"]) {
      const value = qsForm[key];
      if (value != null && String(value) !== "") qs.append(key, String(value));
    }
    const text = qs.toString();
    return text ? `${UPLOAD_URL}?${text}` : UPLOAD_URL;
  }

  async function postMultipart(url, fields, file, afterFileFields) {
    if (http && typeof http.postMultipart === "function") {
      try {
        const res = await http.postMultipart(url, {
          ...fields,
          // v2.9.94: legacy field name — "file" uploads came
          // back with no attachment id (see UPLOAD_URL note).
          [UPLOAD_FILE_FIELD]: {
            buffer: file.buffer,
            filename: file.filename,
            contentType: file.contentType
          },
          // v2.9.95: legacy field order — defaults, file,
          // then voice_clip (mergeWithDefaults puts the
          // caller's fields after the defaults in their
          // original order: upload_1024, voice_clip).
          ...(afterFileFields || {})
        });
        return normalizeHttpResponse(res);
      } catch (err) {
        throw classifiedError(err);
      }
    }
    // Fallback: direct fetch with the session cookie header.
    if (typeof fetch !== "function") {
      const err = new Error("HTTP layer unavailable (postMultipart missing)");
      err.zkErrorClass = "network";
      throw err;
    }
    const fd = new FormData();
    for (const key of Object.keys(fields)) {
      if (fields[key] != null) fd.append(key, String(fields[key]));
    }
    fd.append(
      UPLOAD_FILE_FIELD,
      new Blob([file.buffer], { type: file.contentType }),
      file.filename
    );
    for (const key of Object.keys(afterFileFields || {})) {
      if (afterFileFields[key] != null) fd.append(key, String(afterFileFields[key]));
    }
    const headers = {};
    try {
      if (session && session.jar && typeof session.jar.headerFor === "function") {
        const cookie = await session.jar.headerFor("https://www.facebook.com/");
        if (cookie) headers.Cookie = String(cookie);
      }
    } catch (_) {
      /* proceed without an explicit cookie header */
    }
    const res = await fetch(url, { method: "POST", headers, body: fd });
    const text = await res.text();
    return normalizeHttpResponse({ status: res.status, body: text });
  }

  // ---------- message normalisation ----------

  function assertThreadID(threadID) {
    if (threadID == null || String(threadID).trim() === "") {
      throw validationError("Please pass a threadID to send the message to");
    }
    return String(threadID);
  }

  function normalizeMentionsForSend(msg, body) {
    const out = [];
    const raw = msg.mentions;
    if (!raw) return out;
    const pushMention = (id, tag) => {
      if (id == null || String(id) === "") return;
      const uid = String(id);
      const needle = typeof tag === "string" ? tag : "";
      if (!needle) return;
      const offset = body.indexOf(needle);
      if (offset < 0) return; // tag not present in body: skip, still send
      out.push({ id: uid, offset, length: needle.length });
    };
    if (Array.isArray(raw)) {
      for (const item of raw) {
        if (!item || typeof item !== "object") continue;
        pushMention(item.id != null ? item.id : item.uid, item.tag || item.name);
      }
    } else if (typeof raw === "object") {
      for (const uid of Object.keys(raw)) pushMention(uid, raw[uid]);
    }
    return out;
  }

  function normalizeMessage(msg) {
    const source =
      typeof msg === "string"
        ? { body: msg }
        : msg && typeof msg === "object"
          ? msg
          : { body: msg == null ? "" : String(msg) };
    const out = { ...source };
    if (out.emoji != null && String(out.emoji) !== "" && !out.body) {
      out.body = String(out.emoji);
    }
    out.body = out.body == null ? "" : String(out.body);
    // v2.9.93: fold the `attachments` (plural) key in as
    // well — no key spelling may bypass the attachment
    // routes (Mercury-first + upload-once).
    const rawAttachment = out.attachment != null ? out.attachment : out.attachments;
    const attachments = (rawAttachment == null
      ? []
      : Array.isArray(rawAttachment)
        ? rawAttachment
        : [rawAttachment]
    ).filter((a) => a != null && a !== "");
    out.attachment = attachments;
    delete out.attachments;
    if (attachments.length) {
      const validation = zkErrors.validateAttachments(attachments);
      if (!validation.ok) throw validationError(validation.error);
    }
    const hasContent =
      out.body.trim() !== "" ||
      attachments.length > 0 ||
      (out.sticker != null && String(out.sticker) !== "") ||
      (out.emoji != null && String(out.emoji) !== "") ||
      out.location != null ||
      (out.url != null && String(out.url) !== "");
    if (!hasContent) {
      throw validationError("Message should have a body, attachment, sticker or emoji");
    }
    out.mentionsList = normalizeMentionsForSend(out, out.body);
    out.textEffectId = getTextEffectId(out);
    out.effectInfo = getEffectInfo(out);
    return out;
  }

  function emojiSizeValue(msg) {
    if (msg.emojiSize == null) return null;
    const raw = String(msg.emojiSize).toLowerCase();
    return EMOJI_SIZES[raw] || (/^\d+$/.test(raw) ? raw : null);
  }

  // ---------- attachments ----------

  async function streamToBuffer(stream) {
    const chunks = [];
    let total = 0;
    for await (const chunk of stream) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > MAX_STREAM_BYTES) {
        throw validationError("Attachment stream exceeds the maximum upload size");
      }
      chunks.push(buf);
    }
    return Buffer.concat(chunks);
  }

  async function fetchToBuffer(url) {
    if (typeof fetch !== "function") {
      throw validationError("Cannot fetch attachment URL without fetch support");
    }
    // v2.9.2: hard timeout — a hung cover/preview fetch must
    // surface as a classified network error (callers fall back
    // to a caption), never hang the send indefinitely.
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), 10000) : null;
    if (timer && typeof timer.unref === "function") timer.unref();
    let res;
    try {
      res = await fetch(url, { signal: controller ? controller.signal : undefined });
    } catch (err) {
      if (controller && controller.signal.aborted) {
        const timeoutErr = new Error("Attachment URL fetch timed out after 10000ms");
        timeoutErr.zkErrorClass = "network";
        timeoutErr.code = "ZK_TIMEOUT";
        throw timeoutErr;
      }
      throw err;
    } finally {
      if (timer) clearTimeout(timer);
    }
    if (!res.ok) {
      const err = new Error(`Attachment URL fetch failed (HTTP ${res.status})`);
      err.zkErrorClass = "network";
      err.statusCode = res.status;
      throw err;
    }
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > MAX_STREAM_BYTES) {
      throw validationError("Attachment exceeds the maximum upload size");
    }
    return {
      buffer: buf,
      contentType: res.headers.get("content-type") || undefined
    };
  }

  // v2.9.92: a stream can be drained only once. Route
  // fallbacks (LS -> MQTT -> Mercury) used to re-upload the
  // same stream object and read 0 bytes, so every fallback
  // failed with an unknown upload error. Cache the drained
  // bytes per stream object and reuse them on re-upload.
  const streamFileCache = new WeakMap();

  // v2.9.94: Facebook's upload endpoint types the file by
  // filename extension + content type. A music preview
  // stream named just "file" with application/octet-stream
  // uploads as an untyped blob the endpoint will not turn
  // into an audio attachment. Sniff the audio magic bytes
  // and make sure filename extension and content type
  // agree (m4a -> audio/mp4, mp3 -> audio/mpeg).
  function sniffAudio(buffer) {
    if (!buffer || buffer.length < 4) return null;
    const head = buffer.toString("ascii", 0, 4);
    if (head.startsWith("ID3") || (buffer[0] === 0xff && (buffer[1] & 0xe0) === 0xe0)) {
      return { ext: "mp3", contentType: "audio/mpeg" };
    }
    if (head === "OggS") return { ext: "ogg", contentType: "audio/ogg" };
    if (head === "RIFF" && buffer.length >= 12 && buffer.toString("ascii", 8, 12) === "WAVE") {
      return { ext: "wav", contentType: "audio/wav" };
    }
    if (buffer.length >= 12 && buffer.toString("ascii", 4, 8) === "ftyp") {
      const brand = buffer.toString("ascii", 8, 12);
      if (/^M4[ABP]/.test(brand)) return { ext: "m4a", contentType: "audio/mp4" };
      return { ext: "mp4", contentType: "video/mp4" };
    }
    return null;
  }

  const MIME_TO_EXT = {
    "audio/mp4": "m4a",
    "audio/x-m4a": "m4a",
    "audio/mpeg": "mp3",
    "audio/ogg": "ogg",
    "audio/wav": "wav",
    "audio/x-wav": "wav",
    "image/jpeg": "jpg",
    "image/png": "png",
    "image/webp": "webp",
    "image/gif": "gif",
    "video/mp4": "mp4"
  };

  function normalizeUploadFile(buffer, filename, contentType) {
    let name = String(filename || "file");
    let type = String(contentType || "").split(";")[0].trim().toLowerCase();
    const dot = name.lastIndexOf(".");
    let ext = dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
    const sniffed = sniffAudio(buffer);
    if (ext === "m4a") type = "audio/mp4";
    else if (ext === "mp3") type = "audio/mpeg";
    if (!ext) {
      const derived = (sniffed && sniffed.ext) || MIME_TO_EXT[type] || "";
      if (derived) {
        name = `${name}.${derived}`;
        ext = derived;
      }
    }
    if ((!type || type === "application/octet-stream") && sniffed) {
      type = sniffed.contentType;
    }
    if (!type) type = mimeForFilename(name);
    return { filename: name, contentType: type };
  }

  async function attachmentToFile(attachment) {
    if (attachment == null) throw validationError("Attachment should not be empty");
    if (
      attachment &&
      typeof attachment === "object" &&
      (typeof attachment.pipe === "function" || typeof attachment.on === "function") &&
      streamFileCache.has(attachment)
    ) {
      return { ...streamFileCache.get(attachment) };
    }
    let buffer = null;
    let filename = "";
    let contentType = "";

    if (Buffer.isBuffer(attachment)) {
      buffer = attachment;
      // v2.9.36: sniff magic bytes so a bare Buffer upload
      // (e.g. the avatar-effect WebP) is typed as an image,
      // not uploaded as a generic "file" attachment.
      if (buffer.length >= 12 && buffer.toString("ascii", 0, 4) === "RIFF" && buffer.toString("ascii", 8, 12) === "WEBP") {
        filename = "zk-attachment.webp";
        contentType = "image/webp";
      } else if (buffer.length >= 4 && buffer[0] === 0x89 && buffer.toString("ascii", 1, 4) === "PNG") {
        filename = "zk-attachment.png";
        contentType = "image/png";
      } else if (buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8) {
        filename = "zk-attachment.jpg";
        contentType = "image/jpeg";
      } else if (buffer.length >= 4 && buffer.toString("ascii", 0, 4) === "GIF8") {
        filename = "zk-attachment.gif";
        contentType = "image/gif";
      }
    } else if (typeof attachment === "string") {
      if (/^https?:\/\//i.test(attachment)) {
        const fetched = await fetchToBuffer(attachment);
        buffer = fetched.buffer;
        contentType = fetched.contentType || "";
        filename = path.basename(new URL(attachment).pathname) || "file";
      } else {
        buffer = await fs.promises.readFile(attachment);
        filename = path.basename(attachment);
      }
    } else if (typeof attachment === "object") {
      filename =
        attachment.filename ||
        attachment.fileName ||
        attachment.name ||
        (attachment.path ? path.basename(String(attachment.path)) : "") ||
        "";
      contentType =
        attachment.contentType ||
        attachment.content_type ||
        attachment.mimeType ||
        (attachment.headers &&
          (attachment.headers["content-type"] || attachment.headers["Content-Type"])) ||
        "";
      if (Buffer.isBuffer(attachment.buffer)) buffer = attachment.buffer;
      else if (Buffer.isBuffer(attachment.data)) buffer = attachment.data;
      else if (attachment instanceof Uint8Array) buffer = Buffer.from(attachment);
      else if (typeof attachment.arrayBuffer === "function") {
        buffer = Buffer.from(await attachment.arrayBuffer());
      } else if (typeof attachment.pipe === "function" || typeof attachment.on === "function") {
        buffer = await streamToBuffer(attachment);
        if (!filename && attachment.path) filename = path.basename(String(attachment.path));
      } else if (typeof attachment.path === "string" && attachment.path) {
        buffer = await fs.promises.readFile(attachment.path);
      } else if (typeof attachment.url === "string" && /^https?:\/\//i.test(attachment.url)) {
        const fetched = await fetchToBuffer(attachment.url);
        buffer = fetched.buffer;
        if (!contentType) contentType = fetched.contentType || "";
        if (!filename) filename = path.basename(new URL(attachment.url).pathname) || "file";
      }
    }
    if (!buffer) {
      throw validationError("Attachment should be a stream, buffer, file path or URL");
    }
    if (buffer.length === 0) {
      // v2.9.93: a 0-byte upload (drained/empty stream,
      // empty download) used to reach Facebook and come
      // back as an opaque "unknown" failure with no
      // attachment log line. Fail fast as a network-class
      // error so the adapter's alternate route + verify
      // (and the caller's ❌) engage instead.
      const emptyErr = new Error("Attachment is empty (0 bytes)");
      emptyErr.zkErrorClass = "network";
      emptyErr.code = "ZK_ATTACH_EMPTY";
      throw emptyErr;
    }
    if (!filename) filename = "file";
    if (!contentType) contentType = mimeForFilename(filename);
    // v2.9.94: extension/content-type agreement for the
    // upload endpoint (audio magic sniff; see above).
    const normalized = normalizeUploadFile(buffer, filename, contentType);
    filename = normalized.filename;
    contentType = normalized.contentType;
    const check = zkErrors.validateAttachments([{ size: buffer.length, filename }]);
    if (!check.ok) throw validationError(check.error);
    const file = { buffer, filename, contentType };
    if (
      attachment &&
      typeof attachment === "object" &&
      (typeof attachment.pipe === "function" || typeof attachment.on === "function")
    ) {
      streamFileCache.set(attachment, file);
    }
    return file;
  }

  // v2.9.95: deep upload-id search over the payload
  // subtree. The v2.9.94 parser only checked
  // metadata[0]/metadata-object/direct payload fields;
  // the live 22:38 response had a payload the parser
  // could not read an id from. Priority: (1) specific id
  // keys (audio_id/video_id/image_id/file_id/fbid/
  // attachment_id) anywhere in the payload, shallowest
  // first; (2) the legacy metadata rule — metadata[0]'s
  // first key; (3) a generic id inside a metadata
  // container. Top-level rid/lid request ids are never
  // candidates (the search starts at payload).
  const UPLOAD_SPECIFIC_ID_KEYS = [
    "audio_id", "video_id", "image_id", "file_id",
    "fbid", "attachment_id", "attachmentID"
  ];

  function kindFromIdKey(key) {
    if (key === "audio_id") return "audio";
    if (key === "video_id") return "video";
    if (key === "image_id") return "image";
    if (key === "file_id") return "file";
    return null;
  }

  function scalarId(value) {
    if (value == null || typeof value === "object") return "";
    const text = String(value).trim();
    return text === "0" ? "" : text;
  }

  function findUploadId(parsed) {
    if (!parsed || typeof parsed !== "object") return null;
    const root =
      parsed.payload && typeof parsed.payload === "object" ? parsed.payload : parsed;
    const queue = [{ node: root, depth: 0, inMeta: false }];
    const seen = new Set();
    let nodes = 0;
    let metaFirstKey = null;
    let metaGenericId = null;
    while (queue.length) {
      const { node, depth, inMeta } = queue.shift();
      if (!node || typeof node !== "object" || seen.has(node) || depth > 6) continue;
      seen.add(node);
      if (++nodes > 800) break;
      if (Array.isArray(node)) {
        for (const item of node) queue.push({ node: item, depth: depth + 1, inMeta });
        continue;
      }
      for (const key of UPLOAD_SPECIFIC_ID_KEYS) {
        const id = scalarId(node[key]);
        if (id) return { id, kind: kindFromIdKey(key), via: key };
      }
      if (node.metadata && typeof node.metadata === "object") {
        const meta = Array.isArray(node.metadata) ? node.metadata[0] : node.metadata;
        if (meta && typeof meta === "object" && !metaFirstKey) {
          const keys = Object.keys(meta);
          if (keys.length) {
            const id = scalarId(meta[keys[0]]);
            if (id) metaFirstKey = { id, kind: kindFromIdKey(keys[0]), via: `metadata.${keys[0]}` };
          }
        }
      }
      if (inMeta && !metaGenericId) {
        const id = scalarId(node.id);
        if (id) metaGenericId = { id, kind: null, via: "metadata.id" };
      }
      for (const key of Object.keys(node)) {
        queue.push({
          node: node[key],
          depth: depth + 1,
          inMeta: inMeta || key === "metadata"
        });
      }
    }
    return metaFirstKey || metaGenericId;
  }

  // v2.9.94: sanitized Facebook error summary for the
  // route=upload log line — error code + first 120 chars
  // of the description, control chars stripped. FB error
  // descriptions carry no cookies/tokens; nothing else
  // from the response is logged.
  function sanitizeFbErrorText(text) {
    return String(text || "")
      .replace(/[\u0000-\u001f\u007f]+/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 120);
  }

  function uploadErrorFrom(err, parsed) {
    let code = null;
    let message = "";
    if (err && typeof err === "object") {
      const rawCode = err.code != null ? err.code : err.error;
      if (rawCode != null && /^\d+$/.test(String(rawCode))) code = String(rawCode);
      message = sanitizeFbErrorText(err.errorDescription || err.message || "");
    }
    // v2.9.95: deep error search + payload diagnostics.
    // The thrown path carries zkFbDiag from fbErrorFrom;
    // the parsed path computes it here.
    let diag = err && err.zkFbDiag ? err.zkFbDiag : null;
    if (parsed && typeof parsed === "object") {
      const found = deepFindFbError(parsed);
      if (found) {
        if (code == null && found.code != null) code = String(found.code);
        if (!message) message = found.message;
      }
      diag = payloadDiag(parsed);
    }
    if (!diag) diag = { payloadKeys: "none", payloadError: "none" };
    if (!message) {
      const keys =
        parsed && typeof parsed === "object"
          ? Object.keys(parsed).slice(0, 8).join(",")
          : "";
      message = `no attachment id in Facebook response${keys ? ` (keys: ${keys})` : ""}`;
    }
    const out = new Error(
      `fb_error_${code || "unknown"}:${message} payloadKeys=${diag.payloadKeys} payloadError=${diag.payloadError}`
    );
    out.code = code || "ZK_UPLOAD_NO_ID";
    out.zkFbDiag = diag;
    // v2.9.95: classify from the FB code/message so a
    // checkpoint/auth verdict inside the payload is a
    // hard stop (no alternate-route retry storm), not an
    // "unknown" the adapter keeps retrying.
    let cls = err && err.zkErrorClass ? err.zkErrorClass : null;
    if (!cls) {
      try {
        cls = zkErrors.classifyError({
          code: code != null ? Number(code) : null,
          error: code != null ? Number(code) : null,
          message
        }).class;
      } catch (_) {
        cls = "unknown";
      }
    }
    out.zkErrorClass = cls || "unknown";
    if (err && err.statusCode != null) out.statusCode = err.statusCode;
    return out;
  }

  async function uploadAttachmentImpl(attachment) {
    const file = await attachmentToFile(attachment);
    let parsed;
    try {
      // v2.9.94: legacy wire — upload host, upload_1024
      // file field (in postMultipart), voice_clip=true,
      // common form fields (__user/__a/__req/__rev/
      // fb_dtsg/jazoest via commonForm).
      // v2.9.95: legacy field order (defaults, file,
      // voice_clip) + defaults in the query string too
      // (postFormDataWithDefault merges defaults into
      // both; the form merge bumps __req first).
      const form = commonForm();
      parsed = await postMultipart(uploadUrlWithDefaults(), form, file, {
        voice_clip: "true"
      });
    } catch (err) {
      throw uploadErrorFrom(err, null);
    }
    const found = findUploadId(parsed);
    if (!found) {
      throw uploadErrorFrom(null, parsed);
    }
    const kind =
      found.kind ||
      zkErrors.detectAttachmentKind({ filename: file.filename, contentType: file.contentType });
    return {
      ID: String(found.id),
      id: String(found.id),
      attachmentID: String(found.id),
      kind,
      ids: [String(found.id)]
    };
  }

  function uploadAttachment(attachment, callback) {
    return dual(uploadAttachmentImpl(attachment).catch((e) => { throw classifiedError(e); }), callback);
  }

  async function uploadAll(attachments) {
    const uploaded = [];
    for (const att of attachments) {
      uploaded.push(await uploadAttachmentImpl(att));
    }
    return uploaded;
  }

  // ---------- MQTT send ----------

  function mqttPublish(mqtt, topic, payload, opts) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (err) => {
        if (settled) return;
        settled = true;
        if (err) reject(err);
        else resolve();
      };
      try {
        const result = mqtt.publish(topic, payload, opts || { qos: 0 }, (err) =>
          done(err || null)
        );
        if (result && typeof result.then === "function") {
          result.then(() => done(null), (err) => done(err));
        } else if (mqtt.publish.length < 4) {
          done(null);
        }
      } catch (err) {
        done(err);
      }
    });
  }

  // ---------- effects (v2.9.5) ----------

  const sendLog = (deps && deps.log) || null;
  function logEffectSend(text) {
    try {
      if (sendLog && typeof sendLog.info === "function") sendLog.info("sendMessage", text);
      else require("npmlog").info("sendMessage", text);
    } catch (_) { /* logging must never break a send */ }
  }

  // Verified text-effect wire fields: text_effect_id plus the
  // captured power-up pair (numeric power_up_style and the
  // named metadata_dataclass.power_up.power_up_style) for
  // ids 1-4. Unverified candidates (magic/seasonal) keep
  // text_effect_id only — no invented power-up fields. The
  // power-up lookup keys off textEffectId (not effectInfo)
  // so a seasonal fallback retry — whose effectInfo
  // still names the candidate — gets the fallback's fields.
  function applyTextEffectToPayload(payload, msg) {
    if (!msg.textEffectId) return;
    payload.text_effect_id = msg.textEffectId;
    const powerUp = getPowerUpFields(msg.textEffectId);
    if (powerUp && String(powerUp.power_up_style) === String(msg.textEffectId)) {
      payload.power_up_style = powerUp.power_up_style;
      payload.metadata_dataclass = JSON.stringify(powerUp.metadata_dataclass);
    }
  }

  function applyTextEffectToForm(form, msg) {
    if (!msg.textEffectId) return;
    form.text_effect_id = msg.textEffectId;
    form["text_effect_ids[0]"] = msg.textEffectId;
    const powerUp = getPowerUpFields(msg.textEffectId);
    if (powerUp && String(powerUp.power_up_style) === String(msg.textEffectId)) {
      form.power_up_style = String(powerUp.power_up_style);
      form.metadata_dataclass = JSON.stringify(powerUp.metadata_dataclass);
    }
  }

  // ---------- Lightspeed native send (v2.9.37) ----------

  // Last thread this sender touched (sends + typing). The
  // reaction action uses it as the LS thread_key fallback when
  // the caller only knows a message id (same fallback the nx
  // reaction path uses).
  let lastThreadID = "";
  function noteThread(threadID) {
    if (threadID != null && String(threadID) !== "") lastThreadID = String(threadID);
  }

  function lsAvailable(mqtt) {
    return Boolean(mqtt && mqttConnected(mqtt) && typeof mqtt.publishLsTask === "function");
  }

  function publishLsTask(opts) {
    const mqtt = mqttOf();
    if (!lsAvailable(mqtt)) {
      const err = new Error("MQTT not connected");
      err.zkErrorClass = "network";
      err.code = "MQTT_NOT_CONNECTED";
      return Promise.reject(err);
    }
    return mqtt.publishLsTask(opts);
  }

  function publishLsSignal(opts) {
    const mqtt = mqttOf();
    if (!mqtt || !mqttConnected(mqtt) || typeof mqtt.publishLsSignal !== "function") {
      const err = new Error("MQTT not connected");
      err.zkErrorClass = "network";
      err.code = "MQTT_NOT_CONNECTED";
      return Promise.reject(err);
    }
    return mqtt.publishLsSignal(opts);
  }

  function mqttPublishTopic(topic, payload, opts) {
    const mqtt = mqttOf();
    if (!mqtt || !mqttConnected(mqtt) || typeof mqtt.publish !== "function") {
      const err = new Error("MQTT not connected");
      err.zkErrorClass = "network";
      err.code = "MQTT_NOT_CONNECTED";
      return Promise.reject(err);
    }
    return mqttPublish(mqtt, topic, typeof payload === "string" ? payload : JSON.stringify(payload), opts || { qos: 1 });
  }

  function buildMentionData(msg) {
    const list = Array.isArray(msg.mentionsList) ? msg.mentionsList : [];
    if (!list.length) return null;
    return {
      mention_ids: list.map((m) => String(m.id)).join(","),
      mention_offsets: list.map((m) => String(m.offset)).join(","),
      mention_lengths: list.map((m) => String(m.length)).join(","),
      mention_types: list.map(() => "p").join(",")
    };
  }

  function hasLinks(text) {
    return /(https?:\/\/|www\.|t\.me\/|fb\.me\/|youtu\.be\/|facebook\.com\/|youtube\.com\/)/i.test(String(text || ""));
  }

  /**
   * Label-46 SendMessageTask payload (the native send wire).
   * Returns null for shapes the LS payload cannot express (URL
   * shares) so the caller keeps the legacy path for them.
   */
  function buildLsSendPayload(msg, threadID, { otid, replyToMessage, isSingleUser, uploaded } = {}) {
    if (msg.url != null && String(msg.url) !== "") return null;
    const body = msg.body == null ? "" : String(msg.body);
    const metadata = { media_accessibility_metadata: { alt_text: null } };
    const payload = {
      thread_id: String(threadID),
      otid: String(otid || generateOfflineThreadingId()),
      source: LS_SEND_SOURCE,
      send_type: 1,
      sync_group: 1,
      mark_thread_read: session && session.options && session.options.autoMarkRead ? 1 : 0,
      text: body === "" ? null : body,
      initiating_source: 0,
      skip_url_preview_gen: 1,
      text_has_links: hasLinks(body) ? 1 : 0,
      multitab_env: 0,
      metadata_dataclass: JSON.stringify(metadata)
    };
    const mentionData = buildMentionData(msg);
    if (mentionData) payload.mention_data = mentionData;
    if (msg.sticker != null && String(msg.sticker) !== "") {
      payload.send_type = 2;
      payload.sticker_id = String(msg.sticker);
    }
    if (msg.emoji != null && String(msg.emoji) !== "") {
      payload.send_type = 1;
      payload.text = String(msg.emoji);
      const size = emojiSizeValue(msg);
      payload.hot_emoji_size = size != null ? Number(size) : 1;
    }
    if (msg.location && typeof msg.location === "object" && msg.location.latitude != null && msg.location.longitude != null) {
      payload.send_type = 1;
      payload.location_data = {
        coordinates: {
          latitude: msg.location.latitude,
          longitude: msg.location.longitude
        },
        is_current_location: Boolean(msg.location.current),
        is_live_location: Boolean(msg.location.live)
      };
    }
    const fbids = [];
    if (msg.attachmentFbid != null) {
      for (const f of Array.isArray(msg.attachmentFbid) ? msg.attachmentFbid : [msg.attachmentFbid]) {
        if (f != null && String(f) !== "") fbids.push(String(f));
      }
    }
    if (Array.isArray(uploaded)) {
      for (const u of uploaded) if (u && u.id) fbids.push(String(u.id));
    }
    if (fbids.length) {
      payload.send_type = 3;
      payload.attachment_fbids = fbids;
    }
    if (msg.textEffectId) {
      payload.text_effect_id = /^\d+$/.test(String(msg.textEffectId))
        ? Number(msg.textEffectId)
        : msg.textEffectId;
      const powerUp = getPowerUpFields(msg.textEffectId);
      if (powerUp && String(powerUp.power_up_style) === String(msg.textEffectId)) {
        payload.power_up_style = powerUp.power_up_style;
        metadata.power_up = powerUp.metadata_dataclass.power_up;
        payload.metadata_dataclass = JSON.stringify(metadata);
      }
    }
    const replyId = replyToMessage || msg.replyToMessage || msg.repliedToMessageId;
    if (replyId) {
      payload.reply_metadata = {
        reply_source_id: String(replyId),
        reply_source_type: 1,
        reply_type: 0
      };
    }
    void isSingleUser;
    return payload;
  }

  // v2.9.92: attachment route log line. verify is filled
  // in by the zkEngine adapter's fetch-back check; the
  // engine-level route attempts log verify=skip.
  function logAttachRoute(uploaded, route, ok, startedAt) {
    if (!Array.isArray(uploaded) || !uploaded.length) return;
    const rawKind = String((uploaded[0] && uploaded[0].kind) || "file");
    const kind = rawKind === "image" ? "photo" : rawKind === "audio" || rawKind === "video" ? rawKind : "file";
    logEffectSend(
      `[ZK Send] attach kind=${kind} route=${route} ok=${ok ? "yes" : "no"} verify=skip ms=${Date.now() - startedAt}`
    );
  }

  async function sendViaLs(msg, threadID, replyToMessage, isSingleUser, otid, preUploaded) {
    const mqtt = mqttOf();
    if (!lsAvailable(mqtt)) {
      const err = new Error("MQTT not connected");
      err.zkErrorClass = "network";
      err.code = "MQTT_NOT_CONNECTED";
      throw err;
    }
    const uploaded = preUploaded || (await uploadAll(msg.attachment));
    const payload = buildLsSendPayload(msg, threadID, { otid, replyToMessage, isSingleUser, uploaded });
    if (!payload) {
      const err = new Error("Message shape is not LS-sendable");
      err.zkErrorClass = "validation";
      err.code = "LS_NOT_SENDABLE";
      throw err;
    }
    const ack = await mqtt.publishLsTask({
      taskType: "send_message_mqtt",
      versionId: LS_SEND_VERSION_ID,
      timeoutMs: (deps && (deps.lsAckTimeoutMs || deps.ackTimeoutMs)) || ACK_TIMEOUT_MS,
      tasks: [{
        label: LS_SEND_LABEL,
        payload: JSON.stringify(payload),
        queue_name: String(threadID),
        failure_count: null
      }]
    });
    logEffectSend(`[ZK Send] ls wire=ls-send send_type=${payload.send_type} messageID=${(ack && ack.messageID) || payload.otid}`);
    return {
      threadID: (ack && ack.threadID) || threadID,
      messageID: (ack && ack.messageID) || payload.otid,
      timestamp: Date.now(),
      route: "ls"
    };
  }

  async function sendViaMqtt(msg, threadID, replyToMessage, isSingleUser, otid, preUploaded) {
    const mqtt = mqttOf();
    if (!mqtt || !mqttConnected(mqtt)) {
      const err = new Error("MQTT not connected");
      err.zkErrorClass = "network";
      err.code = "MQTT_NOT_CONNECTED";
      throw err;
    }
    const uploaded = preUploaded || (await uploadAll(msg.attachment));
    const offlineId = otid || generateOfflineThreadingId();
    const payload = {
      body: msg.body,
      thread_id: threadID,
      message_id: offlineId,
      offline_threading_id: offlineId,
      timestamp: Date.now(),
      send_type: 1,
      is_group_thread: isSingleUser !== true
    };
    applyTextEffectToPayload(payload, msg);
    if (msg.sticker != null && String(msg.sticker) !== "") {
      payload.sticker_id = String(msg.sticker);
    }
    if (uploaded.length) {
      // v2.9.92: media on /send_message2 needs send_type 3
      // plus attachment_fbids (the LS/avatar field name);
      // attachment_ids alone with send_type 1 was silently
      // dropped by the server — no ack, no delivery.
      payload.send_type = 3;
      payload.attachment_fbids = uploaded.map((u) => String(u.id));
      payload.attachment_ids = uploaded.map((u) => u.id);
    }
    const replyId = replyToMessage || msg.replyToMessage || msg.repliedToMessageId;
    if (replyId) payload.reply_to_message_id = String(replyId);
    if (msg.mentionsList.length) payload.mentions = msg.mentionsList;
    const emojiSize = emojiSizeValue(msg);
    if (emojiSize) payload.emoji_size = emojiSize;
    if (msg.location && typeof msg.location === "object") {
      payload.location = {
        latitude: msg.location.latitude,
        longitude: msg.location.longitude,
        current: Boolean(msg.location.current)
      };
    }
    if (msg.url) payload.share_url = String(msg.url);

    if (typeof mqtt.waitForAck !== "function") {
      const err = new Error("MQTT ack tracking unavailable");
      err.zkErrorClass = "network";
      throw err;
    }
    // Register the ack waiter BEFORE publishing so a fast echo
    // cannot race past it.
    const ackPromise = mqtt.waitForAck(offlineId, (deps && deps.ackTimeoutMs) || ACK_TIMEOUT_MS);
    ackPromise.catch(() => {});
    await mqttPublish(mqtt, MQTT_SEND_TOPIC, JSON.stringify(payload), { qos: 0 });
    const ack = await ackPromise;
    return {
      threadID,
      messageID: (ack && ack.messageID) || offlineId,
      timestamp: (ack && ack.timestamp) || Date.now(),
      route: "mqtt"
    };
  }

  // ---------- HTTP send ----------

  function findMessageId(parsed, depth) {
    if (!parsed || typeof parsed !== "object" || (depth || 0) > 6) return "";
    const direct = parsed.message_id || parsed.messageId || parsed.messageID;
    if (direct) return String(direct);
    for (const key of Object.keys(parsed)) {
      const found = findMessageId(parsed[key], (depth || 0) + 1);
      if (found) return found;
    }
    return "";
  }

  async function sendViaHttp(msg, threadID, replyToMessage, isSingleUser, preUploaded) {
    const uploaded = preUploaded || (await uploadAll(msg.attachment));
    const formBody = msg.body;
    const offlineId = generateOfflineThreadingId();
    const form = commonForm({
      client: "mercury",
      action_type: "ma-type:user-generated-message",
      message_id: offlineId,
      offline_threading_id: offlineId,
      source: "source:chat:web",
      body: formBody,
      has_attachment: uploaded.length ? "true" : "false",
      timestamp: String(Date.now()),
      signature_id: generateOfflineThreadingId().slice(-8)
    });
    if (isSingleUser === true) form.other_user_fbid = threadID;
    else form.thread_fbid = threadID;

    if (msg.sticker != null && String(msg.sticker) !== "") {
      form.sticker_id = String(msg.sticker);
    }
    applyTextEffectToForm(form, msg);
    const replyId = replyToMessage || msg.replyToMessage || msg.repliedToMessageId;
    if (replyId) form.replied_to_message_id = String(replyId);
    const emojiSize = emojiSizeValue(msg);
    if (emojiSize) form.emoji_size = emojiSize;
    if (msg.location && typeof msg.location === "object") {
      form["location[latitude]"] = String(msg.location.latitude != null ? msg.location.latitude : "");
      form["location[longitude]"] = String(msg.location.longitude != null ? msg.location.longitude : "");
      form["location[current]"] = msg.location.current ? "true" : "false";
    }
    if (msg.url) {
      form["shareable_attachment[share_type]"] = "100";
      form["shareable_attachment[share_url]"] = String(msg.url);
    }
    msg.mentionsList.forEach((mention, i) => {
      form[`profile_xmd[${i}][id]`] = mention.id;
      form[`profile_xmd[${i}][offset]`] = String(mention.offset);
      form[`profile_xmd[${i}][length]`] = String(mention.length);
      form[`profile_xmd[${i}][type]`] = "p";
    });
    const counters = { image: 0, video: 0, audio: 0, file: 0 };
    uploaded.forEach((up, i) => {
      const kindKey = counters[up.kind] != null ? up.kind : "file";
      form[`${kindKey}_ids[${counters[kindKey]}]`] = up.id;
      counters[kindKey] += 1;
      form[`attachment_ids[${i}]`] = up.id;
    });

    const parsed = await postForm(SEND_URL, form);
    const messageID = findMessageId(parsed, 0) || offlineId;
    return { threadID, messageID, timestamp: Date.now(), route: "mercury" };
  }

  // ---------- public send API ----------

  // ZK v2.8.0: unverified seasonal candidate ids degrade to
  // their verified fallback id once, then to whatever the
  // caller/adapter does next. Auth/checkpoint/rate-limit
  // failures never retry (they are not effect problems).
  async function withSeasonalFallback(normalized, attempt) {
    try {
      return await attempt(normalized);
    } catch (err) {
      const info = normalized && normalized.effectInfo;
      const cls = (err && err.zkErrorClass) || null;
      const retryable =
        info &&
        info.verified === false &&
        info.fallbackId &&
        String(info.fallbackId) !== String(normalized.textEffectId) &&
        cls !== "auth" &&
        cls !== "checkpoint" &&
        cls !== "rate-limit";
      if (!retryable) throw err;
      const retryMsg = { ...normalized, textEffectId: String(info.fallbackId) };
      return attempt(retryMsg);
    }
  }

  function sendMessage(msg, threadID, callback, replyToMessage, isSingleUser) {
    const promise = (async () => {
      const tid = assertThreadID(threadID);
      noteThread(tid);
      const normalized = normalizeMessage(msg);
      return withSeasonalFallback(normalized, async (mm) => {
        const mqtt = mqttOf();
        const startedAt = Date.now();
        // v2.9.92: upload ONCE per send attempt and share
        // the uploaded ids across every route. The old
        // per-route uploadAll re-drained streams on
        // fallback (0 bytes -> unknown upload error), which
        // is why LS-fallback attachment sends all failed.
        let uploaded = [];
        if (mm.attachment.length) {
          try {
            uploaded = await uploadAll(mm.attachment);
          } catch (uploadErr) {
            // v2.9.93: an upload failure happens BEFORE the
            // route loop, so no "[ZK Send] attach" line was
            // ever logged for it (live 21:53: zero attach
            // lines on a failed _music send). Log it as the
            // attachment failure it is, then rethrow for
            // the adapter's alternate route + verify.
            const rawKind = String(zkErrors.detectAttachmentKind(mm.attachment[0]) || "file");
            const kind = rawKind === "image" ? "photo" : rawKind === "audio" || rawKind === "video" ? rawKind : "file";
            logEffectSend(
              // v2.9.94: detail carries fb_error_<code>:<msg>
              // (msg capped at 120 chars in uploadErrorFrom).
              // v2.9.95: + payloadKeys/payloadError diagnostics.
              `[ZK Send] attach kind=${kind} route=upload ok=no verify=fail ms=${Date.now() - startedAt} detail=${String((uploadErr && uploadErr.message) || uploadErr || "").slice(0, 340)}`
            );
            throw uploadErr;
          }
        }
        const otid = generateOfflineThreadingId();
        const hardStop = (err) => {
          const cls = (err && err.zkErrorClass) || null;
          return cls === "auth" || cls === "checkpoint" || cls === "rate-limit";
        };
        const tryRoute = async (route, fn) => {
          try {
            const result = await fn();
            logAttachRoute(uploaded, route, true, startedAt);
            return result;
          } catch (err) {
            logAttachRoute(uploaded, route, false, startedAt);
            throw err;
          }
        };
        if (uploaded.length) {
          // v2.9.92: attachments go Mercury-first. The LS
          // label-46 media task (send_type 3) is rejected
          // for uploaded audio (live 2026-12-20: ls
          // fallback reason=unknown on every _music send),
          // while /messaging/send/ with *_ids is the proven
          // legacy attachment wire. LS and MQTT stay as
          // fallbacks with the same uploaded ids + otid.
          // zkAttachRoute="ls" (adapter verify-retry) skips
          // Mercury so the retry is a genuinely alternate
          // route.
          const routes = [];
          if (mm.zkAttachRoute !== "ls") {
            routes.push(["mercury", () => sendViaHttp(mm, tid, replyToMessage, isSingleUser, uploaded)]);
          }
          if (lsAvailable(mqtt)) {
            routes.push(["ls", () => sendViaLs(mm, tid, replyToMessage, isSingleUser, otid, uploaded)]);
          }
          if (mqtt && mqttConnected(mqtt)) {
            routes.push(["mqtt", () => sendViaMqtt(mm, tid, replyToMessage, isSingleUser, otid, uploaded)]);
          }
          if (!routes.length) {
            routes.push(["mercury", () => sendViaHttp(mm, tid, replyToMessage, isSingleUser, uploaded)]);
          }
          let lastErr = null;
          for (const [route, fn] of routes) {
            try {
              return await tryRoute(route, fn);
            } catch (err) {
              if (hardStop(err)) throw err;
              lastErr = err;
              logEffectSend(
                `[ZK Send] attach fallback route=${route} reason=${(err && err.code) || (err && err.zkErrorClass) || "unknown"} detail=${String((err && err.message) || err || "").slice(0, 80)}`
              );
            }
          }
          throw lastErr;
        }
        if (lsAvailable(mqtt)) {
          // Native LS send first. One otid is minted per attempt
          // and reused by the legacy fallback so the server can
          // dedupe if the LS task actually landed.
          try {
            return await sendViaLs(mm, tid, replyToMessage, isSingleUser, otid, uploaded);
          } catch (err) {
            if (hardStop(err)) throw err;
            logEffectSend(
              `[ZK Send] ls fallback wire=mqtt reason=${(err && err.code) || (err && err.zkErrorClass) || "unknown"} detail=${String((err && err.message) || err || "").slice(0, 80)}`
            );
            return sendViaMqtt(mm, tid, replyToMessage, isSingleUser, otid, uploaded);
          }
        }
        if (mqtt && mqttConnected(mqtt)) {
          return sendViaMqtt(mm, tid, replyToMessage, isSingleUser, otid, uploaded);
        }
        return sendViaHttp(mm, tid, replyToMessage, isSingleUser, uploaded);
      });
    })().catch((e) => { throw classifiedError(e); });
    return dual(promise, callback);
  }

  function OldMessage(msg, threadID, callback, replyToMessage, isSingleUser) {
    const promise = (async () => {
      const tid = assertThreadID(threadID);
      noteThread(tid);
      const normalized = normalizeMessage(msg);
      return withSeasonalFallback(normalized, (mm) => sendViaHttp(mm, tid, replyToMessage, isSingleUser));
    })().catch((e) => { throw classifiedError(e); });
    return dual(promise, callback);
  }

  function zkSendHttp(msg, threadID, callbackOrReply, replyOrSingle, maybeSingle) {
    let callback = null;
    let replyToMessage;
    let isSingleUser;
    if (typeof callbackOrReply === "function") {
      callback = callbackOrReply;
      replyToMessage = replyOrSingle;
      isSingleUser = maybeSingle;
    } else {
      replyToMessage = callbackOrReply;
      isSingleUser = replyOrSingle;
    }
    return OldMessage(msg, threadID, callback, replyToMessage, isSingleUser);
  }

  // ---------- typing ----------

  async function doTyping(threadID, isTyping, opts) {
    const tid = String(threadID);
    noteThread(tid);
    const mqtt = mqttOf();
    // ZK v2.9.37: native typing is a type-4 Lightspeed signal
    // (label 3). Fire-and-forget; any failure falls through to
    // the legacy /thread_typing publish, then HTTP.
    if (mqtt && mqttConnected(mqtt) && typeof mqtt.publishLsSignal === "function") {
      try {
        const single = Boolean(opts && opts.isSingleUser);
        await mqtt.publishLsSignal({
          appId: LS_TYPING_APP_ID,
          label: "3",
          version: LS_TYPING_VERSION,
          payload: {
            thread_key: /^\d+$/.test(tid) ? Number(tid) : tid,
            is_group_thread: single ? 0 : 1,
            is_typing: isTyping ? 1 : 0,
            attribution: (opts && opts.type) || 0,
            sync_group: 1,
            thread_type: single ? 1 : 2
          }
        });
        return;
      } catch (_) {
        /* fall through to the legacy typing publish */
      }
    }
    if (mqtt && mqttConnected(mqtt)) {
      try {
        const userID =
          session && typeof session.getCurrentUserID === "function"
            ? session.getCurrentUserID()
            : (session && session.userID) || "";
        await mqttPublish(
          mqtt,
          MQTT_TYPING_TOPIC,
          JSON.stringify({
            thread_id: tid,
            is_typing: isTyping ? 1 : 0,
            sender_fbid: String(userID || "")
          }),
          { qos: 0 }
        );
        return;
      } catch (_) {
        /* fall through to HTTP */
      }
    }
    const form = commonForm({ typ: isTyping ? "1" : "0" });
    if (opts && opts.isSingleUser) form.other_user_fbid = tid;
    else form.thread_fbid = tid;
    await postForm(TYPING_URL, form);
  }

  function sendTypingIndicator(threadID, isTyping, options, callback) {
    // Legacy contract: sendTypingIndicator(threadID, callback) -> end(cb)
    if (typeof isTyping === "function") {
      const startCallback = isTyping;
      let started = false;
      const promise = (async () => {
        if (threadID == null || String(threadID) === "") return;
        await doTyping(threadID, true, {});
        started = true;
      })();
      promise.then(
        () => { try { startCallback(null); } catch (_) {} },
        (err) => { try { startCallback(classifiedError(err)); } catch (_) {} }
      );
      return function end(cb) {
        const finish = () => { if (typeof cb === "function") cb(null); };
        if (!started && threadID == null) {
          finish();
          return;
        }
        doTyping(threadID, false, {}).then(finish, finish);
      };
    }
    let opts = options;
    let cb = callback;
    if (typeof opts === "function") {
      cb = opts;
      opts = {};
    }
    opts = opts && typeof opts === "object" ? opts : {};
    const promise = (async () => {
      if (threadID == null || String(threadID) === "") {
        throw validationError("Please pass a threadID for the typing indicator");
      }
      await doTyping(threadID, Boolean(isTyping), opts);
      if (isTyping && opts.autoStop === true && Number(opts.duration) > 0) {
        const timer = setTimeout(() => {
          doTyping(threadID, false, opts).catch(() => {});
        }, Number(opts.duration));
        if (timer && typeof timer.unref === "function") timer.unref();
      }
    })().catch((e) => { throw classifiedError(e); });
    return dual(promise, cb);
  }

  return {
    sendMessage,
    OldMessage,
    zkSendHttp,
    sendTypingIndicator,
    uploadAttachment,
    // ZK v2.9.37: LS transport passthroughs for the actions
    // layer (reactions/unsend/read) + testable payload builder.
    buildLsSendPayload,
    publishLsTask,
    publishLsSignal,
    mqttPublish: mqttPublishTopic,
    lsAvailable: () => lsAvailable(mqttOf()),
    getLastThreadID: () => lastThreadID
  };
}

module.exports = {
  createSender,
  generateOfflineThreadingId
};
