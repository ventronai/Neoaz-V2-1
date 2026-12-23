"use strict";

/**
 * FCA ZK hardening — shared error classification (by ZK Zihad)
 *
 * Central place used by the send path (sendMessage.js), the listen path
 * (listenMqtt.js), the typing path (sendTypingIndicator.js) and the
 * script-level helpers (scripts/cmds/assets/zkFca.js, zkSession guard).
 *
 * Error classes:
 *   network     transient transport / 5xx trouble — safe to retry once
 *   auth        session/cookie no longer accepted — do NOT retry sends
 *   checkpoint  account locked / security check — stop, alert admin once
 *   rate-limit  Facebook throttling / temporary block — back off, no spam
 *   validation  our own pre-checks (bad props, oversize attachment)
 *   unknown     anything else — surfaced to the caller unchanged
 *
 * SECURITY: nothing in this module ever returns or logs cookie, appState
 * or token VALUES. Messages are passed through redactSecrets() first.
 */

const ERROR_CLASSES = Object.freeze([
  "network",
  "auth",
  "checkpoint",
  "rate-limit",
  "validation",
  "unknown"
]);

// Messenger attachment ceilings. Audio/video match zkMedia.js
// (MAX_AUDIO_SIZE / MAX_VIDEO_SIZE); image/file use Messenger's 25MB cap.
const ATTACHMENT_LIMITS = Object.freeze({
  audio: 26 * 1024 * 1024, // 26MB
  video: 83 * 1024 * 1024, // 83MB
  image: 25 * 1024 * 1024, // 25MB
  file: 25 * 1024 * 1024 // 25MB
});

const NETWORK_CODES = new Set([
  "ECONNRESET",
  "ECONNREFUSED",
  "ECONNABORTED",
  "ETIMEDOUT",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EPIPE",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "ERR_NETWORK",
  "ERR_SOCKET_CONNECTION_TIMEOUT"
]);

// Facebook numeric error codes we recognise (from resData.error / err.error)
const FB_CHECKPOINT_CODES = new Set([1357001]); // blocked login / checkpoint
// 190 = invalid OAuth access token; 1357004 = "Not logged in" — the
// session was accepted for the login handshake but is NOT accepted for
// messaging (seen live on Render: login succeeded, then getSeqId failed
// with 1357004 and the listener stayed dead).
const FB_AUTH_CODES = new Set([190, 1357004]);
const FB_RATE_LIMIT_CODES = new Set([4, 17, 32, 368, 613]); // app/user throttling, temporary block
// 1357032 = generic "Something went wrong" GraphQL failure — transient
// server-side trouble, not a session refusal (v2.3.4 probe audit).
const FB_TRANSIENT_CODES = new Set([1357032]);

function redactSecrets(value) {
  let text = String(value == null ? "" : value);
  // key=value cookie / token pairs — keep the key name, drop the value
  text = text.replace(
    /\b(c_user|xs|datr|sb|fr|wd|presence|i_user|access_token|fb_dtsg|dtsg|cookie|appstate|app_state|token|password|passwd|secret)\s*=\s*[^;\s&"']+/gi,
    "$1=[redacted]"
  );
  // JSON-ish "key":"value" pairs
  text = text.replace(
    /"(c_user|xs|datr|sb|fr|access_token|fb_dtsg|cookie|appstate|token|password|secret)"\s*:\s*"[^"]*"/gi,
    '"$1":"[redacted]"'
  );
  // bare long token-looking strings (defence in depth)
  text = text.replace(/\b[A-Za-z0-9_\-]{60,}\b/g, "[redacted]");
  return text;
}

function collectText(err, depth = 0) {
  if (err == null || depth > 3) return "";
  if (typeof err === "string") return err;
  if (typeof err === "number") return String(err);
  // GraphQL batch failures arrive as an ARRAY of error objects
  // (getSeqId throws resData[0].o0.errors) — walk the items too.
  if (Array.isArray(err)) return err.map(item => collectText(item, depth + 1)).join(" ");
  const parts = [];
  if (err.message) parts.push(String(err.message));
  if (err.error != null && typeof err.error !== "object") parts.push(String(err.error));
  if (err.code) parts.push(String(err.code));
  if (err.type) parts.push(String(err.type));
  // ZK v2.3.5: the former nx engine account_inactive events carry the machine
  // reason here (verification_required / login_blocked /
  // not_logged_in / auth_error) — classify on it too.
  if (err.reason) parts.push(String(err.reason));
  if (err.zkReason) parts.push(String(err.zkReason));
  if (err.error && typeof err.error === "object") parts.push(collectText(err.error, depth + 1));
  if (err.res && typeof err.res === "object") parts.push(collectText(err.res, depth + 1));
  if (err.detail) parts.push(collectText(err.detail, depth + 1));
  return parts.join(" ");
}

function numericCode(err, depth = 0) {
  if (err == null || depth > 3) return null;
  if (typeof err === "number") return err;
  if (Array.isArray(err)) {
    for (const item of err) {
      const found = numericCode(item, depth + 1);
      if (found != null) return found;
    }
    return null;
  }
  if (typeof err !== "object") return null;
  const candidates = [
    err.error,
    err.code,
    err.errorCode,
    err.error_code,
    err.extensions && err.extensions.code
  ];
  for (const c of candidates) {
    if (typeof c === "number" && Number.isFinite(c)) return c;
    if (typeof c === "string" && /^\d+$/.test(c.trim())) return Number(c.trim());
  }
  return null;
}

function statusCodeOf(err) {
  if (!err || typeof err !== "object") return null;
  const candidates = [
    err.statusCode,
    err.status,
    err.response && err.response.status,
    err.res && err.res.statusCode,
    err.res && err.res.status
  ];
  for (const c of candidates) {
    if (typeof c === "number" && Number.isFinite(c)) return c;
  }
  return null;
}

/**
 * Classify any error thrown/returned by the FCA layers.
 * Returns { class, retryable, retryDelayMs, message, code, statusCode }.
 * `message` is a short, secret-free, human-readable summary.
 */
function classifyError(err) {
  const code = numericCode(err);
  const statusCode = statusCodeOf(err);
  const rawText = collectText(err);
  const text = rawText.toLowerCase();

  let cls = "unknown";
  let message = "Unexpected error";

  if (err && typeof err === "object" && ERROR_CLASSES.includes(err.zkErrorClass)) {
    cls = err.zkErrorClass;
    message = redactSecrets(err.error || err.message || "Classified error");
  } else if (
    (code != null && FB_CHECKPOINT_CODES.has(code)) ||
    /checkpoint|account_inactive|verification_required|login_blocked|manual account review|account (is )?(locked|disabled|suspended|blocked)|verify your identity|confirm your identity|security check|unusual activity|blocked login|please login and check/.test(text)
  ) {
    cls = "checkpoint";
    message = "Facebook checkpoint / locked account — browser verification needed";
  } else if (
    statusCode === 429 ||
    (code != null && FB_RATE_LIMIT_CODES.has(code)) ||
    /rate.?limit|too many requests|temporarily blocked|temporarily unavailable due to|spam.*(block|limit)|try again later/.test(text)
  ) {
    cls = "rate-limit";
    message = "Facebook rate limit / temporary block — backing off";
  } else if (
    (code != null && FB_AUTH_CODES.has(code)) ||
    statusCode === 401 ||
    /not logged in|not_logged_in|auth_error|session (expired|invalid|not accepted)|login required|invalid (session|cookie|token|access token)|error retrieving userid|not authorized|unauthorized|cookie invalid|empty appstate|no api|1357004/.test(text)
  ) {
    cls = "auth";
    message = "Session not accepted (logged out or cookie expired)";
  } else if (
    (code != null && FB_TRANSIENT_CODES.has(code)) ||
    (err && typeof err === "object" && NETWORK_CODES.has(String(err.code || ""))) ||
    (statusCode != null && statusCode >= 500) ||
    /econnreset|econnrefused|etimedout|enotfound|eai_again|socket hang up|network|fetch failed|connection (refused|reset|closed|timed out)|timed? ?out|server unavailable|tms_timeout|mqtt.*(disconnect|closed|offline)|getaddrinfo|login_in_progress|login attempt .* already in progress/.test(text)
  ) {
    cls = "network";
    message = statusCode != null && statusCode >= 500
      ? `Network/server error (HTTP ${statusCode})`
      : "Network error (connection problem)";
  } else if (
    /attachment should be|dissallowed props|disallowed props|emoji property|emojisize property|body is not empty|mention tags must be|location property|exceeds the .* limit|too large|pass a threadid|message should be of type|threadid should be of type/.test(text)
  ) {
    cls = "validation";
    message = redactSecrets((err && (err.error || err.message)) || "Invalid message");
  } else if (rawText) {
    message = redactSecrets(rawText).slice(0, 200);
  }

  const retryable = cls === "network" || cls === "rate-limit";
  return {
    class: cls,
    retryable,
    // rate-limit retries wait longer; a fast retry makes throttling worse
    retryDelayMs: cls === "rate-limit" ? 2500 : backoffDelay(0),
    message,
    code,
    statusCode
  };
}

function isRetryable(err) {
  return classifyError(err).retryable;
}

/**
 * True when the error means the Facebook session itself is not accepted
 * (auth / checkpoint): retrying sends or re-dialling MQTT with the same
 * session cannot help — only a fresh login (after any checkpoint is
 * cleared) can. Callers route these to the re-login recovery path.
 */
function isSessionDeadError(err) {
  const cls = classifyError(err).class;
  return cls === "auth" || cls === "checkpoint";
}

/**
 * Exponential backoff with ±30% jitter.
 * backoffDelay(0) ≈ base, backoffDelay(1) ≈ base*factor, capped at max.
 */
function backoffDelay(attempt, options = {}) {
  const base = options.baseMs != null ? options.baseMs : 800;
  const factor = options.factor != null ? options.factor : 2;
  const max = options.maxMs != null ? options.maxMs : 30000;
  const jitterRatio = options.jitterRatio != null ? options.jitterRatio : 0.3;
  const random = options.random || Math.random;
  const n = Math.max(0, Math.floor(Number(attempt) || 0));
  const raw = Math.min(max, base * Math.pow(factor, n));
  const jittered = raw * (1 - jitterRatio + random() * jitterRatio * 2);
  return Math.round(Math.max(0, jittered));
}

/** One-line, secret-free log summary: "[network] Network error …" */
function formatErrorForLog(err, context) {
  const c = classifyError(err);
  const prefix = context ? `${context}: ` : "";
  return `${prefix}[${c.class}] ${c.message}`;
}

// ---------- Attachment pre-checks ----------

const EXT_KIND = {
  mp3: "audio", m4a: "audio", aac: "audio", ogg: "audio", opus: "audio",
  wav: "audio", flac: "audio", amr: "audio",
  mp4: "video", mov: "video", webm: "video", mkv: "video", avi: "video", "3gp": "video",
  jpg: "image", jpeg: "image", png: "image", gif: "image", webp: "image", bmp: "image", heic: "image"
};

function kindFromContentType(ct) {
  if (!ct) return null;
  const t = String(ct).toLowerCase();
  if (t.startsWith("audio/")) return "audio";
  if (t.startsWith("video/")) return "video";
  if (t.startsWith("image/")) return "image";
  return null;
}

function detectAttachmentKind(att) {
  if (att == null) return "file";
  // v2.9.93: URL/path string attachments (music-engine
  // fallback sends the preview URL string) carry their
  // kind in the extension — a bare string used to fall
  // through to "file", hiding audio/video from the
  // attachment routing + verify logs.
  if (typeof att === "string") {
    const clean = att.split(/[?#]/)[0];
    const ext = clean.split(".").pop().toLowerCase().replace(/[^a-z0-9]/g, "");
    return EXT_KIND[ext] || "file";
  }
  if (typeof att !== "object") return "file";
  const fromType = kindFromContentType(
    att.contentType || att.content_type || att.mimeType || (att.headers && (att.headers["content-type"] || att.headers["Content-Type"]))
  );
  if (fromType) return fromType;
  const name = String(att.path || att.filename || att.name || att.fileName || att.url || "");
  const ext = name.split(".").pop().toLowerCase().replace(/[^a-z0-9]/g, "");
  if (EXT_KIND[ext]) return EXT_KIND[ext];
  if (att.kind && ATTACHMENT_LIMITS[att.kind]) return att.kind;
  return "file";
}

function getAttachmentSize(att) {
  if (att == null) return null;
  if (Buffer.isBuffer(att)) return att.length;
  if (typeof att !== "object") return null;
  for (const key of ["size", "length", "contentLength", "content_length", "fileSize"]) {
    if (typeof att[key] === "number" && Number.isFinite(att[key]) && att[key] >= 0) return att[key];
  }
  const headers = att.headers || {};
  const cl = headers["content-length"] || headers["Content-Length"];
  if (cl != null && /^\d+$/.test(String(cl))) return Number(cl);
  if (typeof att.path === "string" && att.path) {
    try {
      const fs = require("fs");
      const stat = fs.statSync(att.path);
      if (stat && typeof stat.size === "number") return stat.size;
    } catch (_) {
      return null; // cannot stat — size unknown, do not block
    }
  }
  return null;
}

function formatMB(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(1)}MB`;
}

/**
 * Pre-flight one attachment. Unknown size => ok (we never block what we
 * cannot measure). Known size over the Messenger limit => clear error.
 */
function validateAttachment(att, index = 0) {
  const kind = detectAttachmentKind(att);
  const limit = ATTACHMENT_LIMITS[kind];
  const size = getAttachmentSize(att);
  if (size != null && size > limit) {
    return {
      ok: false,
      kind,
      size,
      limit,
      index,
      zkErrorClass: "validation",
      error:
        `Attachment ${index + 1} (${kind}, ${formatMB(size)}) exceeds the Messenger ${kind} limit of ${formatMB(limit)}. ` +
        "Please send a smaller file."
    };
  }
  return { ok: true, kind, size, limit, index };
}

function validateAttachments(attachments) {
  const list = Array.isArray(attachments) ? attachments : [attachments];
  for (let i = 0; i < list.length; i++) {
    const result = validateAttachment(list[i], i);
    if (!result.ok) return result;
  }
  return { ok: true };
}

// ---------- Shared session state (FCA <-> session guard) ----------
// listenMqtt/sendMessage record what they learn; zkSession reads it.
// Holds only state + class + timestamps — never cookie/appState values.

const sessionState = {
  state: "unknown", // unknown | live | dead
  errorClass: null,
  updatedAt: 0,
  deadSince: 0
};

function setSessionState(state, errorClass) {
  sessionState.state = state;
  sessionState.errorClass = errorClass || null;
  sessionState.updatedAt = Date.now();
  if (state === "dead" && !sessionState.deadSince) sessionState.deadSince = sessionState.updatedAt;
  if (state === "live") sessionState.deadSince = 0;
  return { ...sessionState };
}

function getSessionState() {
  return { ...sessionState };
}

module.exports = {
  ERROR_CLASSES,
  ATTACHMENT_LIMITS,
  classifyError,
  isRetryable,
  isSessionDeadError,
  backoffDelay,
  redactSecrets,
  formatErrorForLog,
  detectAttachmentKind,
  getAttachmentSize,
  validateAttachment,
  validateAttachments,
  setSessionState,
  getSessionState
};
