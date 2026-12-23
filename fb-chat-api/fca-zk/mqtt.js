"use strict";

/**
 * FCA ZK engine (original, by ZK Zihad) — MQTT listener.
 *
 * Connects to Facebook's edge-chat MQTT-over-WebSocket endpoint,
 * creates the Messenger sync queue, and translates incoming deltas
 * into GoatBot events via ./events.
 *
 * Raw callback contract (what the zkEngine adapter consumes):
 *   callback({ type: "ready" })                          once, on the
 *     first valid /t_ms sync payload (even with zero deltas)
 *   callback({ type: "account_inactive", reason, error }) session-dead
 *     (reason "login_blocked" for checkpoint, "not_logged_in" for auth)
 *   callback({ type: "stop_listen", error })             disconnect /
 *     connect failure after (or before) becoming healthy
 *   callback(null, event)                                GoatBot events
 *
 * Self filtering lives here: message / message_reply /
 * message_reaction / message_unsend CAUSED by the bot account are
 * dropped unless options.selfListen; log events from the bot are
 * dropped unless options.selfListenEvent. For reactions the actor
 * is the reactor (userID), not the reacted message's author
 * (senderID) — see eventActorID. Ack detection for outbound sends
 * runs on the raw payload BEFORE filtering, so a filtered self-echo
 * still resolves a pending send.
 *
 * The returned listener also exposes publish() and waitForAck() for
 * the sender (send.js): publish(topic, payload, opts, cb) and
 * waitForAck(offlineThreadingId, timeoutMs) -> { messageID, ... }.
 * Acks are recognised from /t_sr send responses and from self
 * NewMessage deltas carrying the same offline threading id.
 *
 * ZK v2.9.37: Lightspeed task transport. publishLsTask() publishes
 * the /ls_req envelope (app_id, JSON payload with tasks/epoch_id/
 * version_id, request_id, type 3) and routes the matching /ls_resp
 * ack back by request_id — the native wire behind label-46 sends
 * (music stickers, avatar effects, stickers, text effects),
 * label-29 reactions and label-33 unsends. publishLsSignal()
 * covers the type-4 fire-and-forget envelope (typing, label 3).
 * Ack extraction follows the public /ls_resp step shapes; a null
 * extraction means the server rejected the task and the caller
 * falls back. LS payloads are never logged (they can carry
 * message bodies).
 */

const crypto = require("crypto");
const zkErrors = require("../src/zkErrors");
const defaultEvents = require("./events");
const { newGuid, DEFAULT_USER_AGENT } = require("./session");

// ZK v2.7.2: subscribe to the topic set the proven legacy listener
// uses on this gateway (plus /t_sr for send acks). The v2.7.1 set
// omitted the sync/presence topics Facebook's gateway expects and
// included topics it does not serve.
const SUBSCRIBE_TOPICS = [
  "/legacy_web",
  "/webrtc",
  "/rtc_multi",
  "/onevc",
  "/br_sr",
  "/sr_res",
  "/t_ms",
  "/t_sr",
  // ZK v2.9.37: Lightspeed task acks. Without this subscription
  // every /ls_req publish would time out unanswered.
  "/ls_resp",
  "/thread_typing",
  "/orca_typing_notifications",
  "/notify_disconnect",
  "/orca_presence",
  "/legacy_web_mtouch"
];
const SYNC_QUEUE_TOPIC = "/messenger_sync_create_queue";
const DEFAULT_TMS_TIMEOUT_MS = 25000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEFAULT_ACK_TIMEOUT_MS = 12000;
const RECENT_ACK_TTL_MS = 30000;
const RECENT_ACK_CAP = 50;
// ZK v2.8.6: the MQTT username payload advertises the web client
// (ct "websocket", web aid), so the User-Agent on the WS upgrade
// and in the username `a` field must be a desktop browser UA.
// Live failure: the session UA was an Android mobile UA (bot
// config), and edge-chat closed every ZK generation before
// CONNACK while the nx engine (desktop-shaped) connected on the
// same cookie. A mobile session UA therefore falls back to the
// desktop default for MQTT only; HTTP keeps the session UA.
const FALLBACK_USER_AGENT = DEFAULT_USER_AGENT;

function isMobileUserAgent(ua) {
  return /android|iphone|ipad|ipod|mobile/i.test(String(ua || ""));
}

function mqttUserAgent(session) {
  const ua = session && session.options ? session.options.userAgent : "";
  if (typeof ua === "string" && ua && !isMobileUserAgent(ua)) return ua;
  return FALLBACK_USER_AGENT;
}

function str(value) {
  return value == null ? "" : String(value);
}

/**
 * Who CAUSED this event (the self-filter's actor).
 *
 * ZK v2.9.89: reaction events carry TWO ids — userID is the
 * REACTOR and senderID is the reacted message's AUTHOR
 * (events.js reactionEvent, v2.9.88). Keying the self-filter
 * on senderID therefore read every reaction to one of the
 * bot's own messages as a self event and dropped it when
 * selfListen=false — admin 😡-unsend could never fire, even
 * though the parsed event and its fields were correct (live
 * 2026-12-20 20:29 +06: "[FCA ZK] reaction emoji=😡
 * sender=<bot> user=<admin>" logged, then silence). The
 * actor of a reaction is the reactor; for every other type
 * senderID/author already names the actor.
 */
function eventActorID(event) {
  if (!event || typeof event !== "object") return "";
  if (event.type === "message_reaction")
    return str(event.userID || event.senderID || event.author);
  return str(event.senderID || event.author || event.userID);
}

/**
 * Delivery policy for one parsed event: option gates
 * (typing/presence/log listening) plus the self filter —
 * events the bot account itself caused are dropped unless
 * selfListen / selfListenEvent allows them. Pure so the
 * angry-react dispatch path is unit-testable.
 */
function shouldDeliverEvent(event, me, opts = {}) {
  if (!event || typeof event !== "object") return false;
  if (event.type === "typ" && opts.listenTyping === false) return false;
  if (event.type === "presence" && opts.updatePresence === false) return false;
  if (event.type === "event" && opts.listenEvents === false) return false;
  const self = str(me);
  if (!self) return true;
  if (eventActorID(event) !== self) return true;
  if (
    event.type === "message" ||
    event.type === "message_reply" ||
    event.type === "message_reaction" ||
    event.type === "message_unsend"
  ) {
    return Boolean(opts.selfListen);
  }
  if (event.type === "event") return Boolean(opts.selfListenEvent);
  return true;
}

function randomDigits(count) {
  let out = "";
  while (out.length < count) out += String(Math.floor(Math.random() * 10));
  return out;
}

function ackTimeoutError() {
  const err = new Error("MQTT ack timeout waiting for ack");
  err.zkErrorClass = "network";
  err.code = "ACK_TIMEOUT";
  return err;
}

function stoppedError() {
  const err = new Error("MQTT listener stopped");
  err.zkErrorClass = "network";
  err.code = "LISTENER_STOPPED";
  return err;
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
      /* diagnostics must never break the listener */
    }
  };
}

function scrubShort(value) {
  let text = String(value == null ? "" : value);
  try {
    text = zkErrors.redactSecrets(text);
  } catch (_) {
    /* keep raw short text */
  }
  return text.replace(/https?:\/\/\S+/gi, "[url]").replace(/\s+/g, " ").trim().slice(0, 160);
}

/**
 * Classify an MQTT-layer failure. CONNACK refusals carry a return
 * code (mqtt.js surfaces it as err.code / packet.returnCode):
 * 4/5 (bad credentials / not authorized) mean the session itself
 * was refused -> auth (session-dead), 3 is a transient server
 * refusal -> network. GraphQL errors keep their own class.
 */
function classifyMqttError(err) {
  if (err && err.zkErrorClass) {
    return { class: err.zkErrorClass, code: err.code != null ? err.code : null, message: scrubShort(err.message || err.error) };
  }
  const code = err && (err.returnCode != null ? err.returnCode : err.code);
  const numeric = typeof code === "number" ? code : (/^\d+$/.test(String(code || "")) ? Number(code) : null);
  const message = scrubShort((err && (err.message || err.error)) || err);
  if (numeric === 4 || numeric === 5 || /not authorized|bad user name|bad credentials|unauthorized/i.test(message)) {
    return { class: "auth", code: numeric, message: "MQTT connection refused: not authorized (session refused)" };
  }
  if (numeric === 3 || /server unavailable/i.test(message)) {
    return { class: "network", code: numeric, message: "MQTT connection refused: server unavailable" };
  }
  const classified = zkErrors.classifyError(err);
  return { class: classified.class, code: classified.code != null ? classified.code : numeric, message: classified.message };
}

/**
 * MQTT username payload (JSON) — the field set edge-chat's web
 * gateway accepts.
 *
 * ZK v2.9.85: align types/fields with the gateway-proven web
 * shape. Live flip 2026-12-20: WS upgrade OK, then the gateway
 * closed every generation (1000 "Bye") right after CONNECT, no
 * CONNACK. Byte-diffing our CONNECT against the working nx
 * engine's showed three divergences: `aid` rode as a string
 * (gateway expects the numeric web MQTT app id), the `p` /
 * `php_override` fields were missing, and an `a` (UA) field the
 * gateway shape does not carry was present. The UA still rides
 * the WS upgrade headers; it does not belong in the username.
 * `aid` is pinned to the numeric web MQTT app id: a
 * page-extracted appID can be a different app's id, and the
 * gateway rejects a CONNECT whose aid is not its own.
 */
const MQTT_WEB_APP_ID = 219994525426954;

function buildUsername(session) {
  const opts = (session && session.options) || {};
  const userID = session && typeof session.getCurrentUserID === "function"
    ? session.getCurrentUserID()
    : str(session && session.userID);
  return {
    u: userID,
    s: Number(ensureSessionIdOf(session)),
    chat_on: opts.online !== false,
    fg: false,
    d: ensureClientIdOf(session),
    ct: "websocket",
    aid: MQTT_WEB_APP_ID,
    aids: null,
    mqtt_sid: "",
    cp: 3,
    ecp: 10,
    st: [],
    pm: [],
    dc: "",
    no_auto_fg: true,
    gas: null,
    pack: [],
    p: null,
    php_override: ""
  };
}

function ensureClientIdOf(session) {
  if (!session.clientID || !UUID_RE.test(String(session.clientID))) {
    session.clientID = newGuid();
  }
  return String(session.clientID);
}

function ensureSessionIdOf(session) {
  if (!session.sessionId || !/^\d+$/.test(String(session.sessionId))) {
    session.sessionId = String(Math.floor(100000000000000 + Math.random() * 900000000000000));
  }
  return String(session.sessionId);
}

/**
 * Edge-chat WSS endpoint. The gateway requires sid AND cid (the
 * device GUID) query params and a lowercase region — v2.7.1 sent
 * neither cid nor a lowercase region, one of the connect gaps
 * behind the ~1s listener deaths.
 */
function buildEndpoint(session) {
  const sid = ensureSessionIdOf(session);
  const cid = ensureClientIdOf(session);
  const fallback = () => {
    const region = session && session.region ? String(session.region) : "prn";
    return `wss://edge-chat.facebook.com/chat?region=${encodeURIComponent(region.toLowerCase())}&sid=${encodeURIComponent(sid)}&cid=${encodeURIComponent(cid)}`;
  };
  const endpoint = session && session.mqttEndpoint ? String(session.mqttEndpoint) : "";
  if (!endpoint) return fallback();
  try {
    // ZK v2.8.6: a page-extracted endpoint can carry Facebook's
    // own sid/cid. The gateway cross-checks them against the
    // CONNECT username (s / d), so always overwrite with ours —
    // appending only when absent left a mismatched pair live.
    const u = new URL(endpoint);
    u.searchParams.set("sid", sid);
    u.searchParams.set("cid", cid);
    const region = u.searchParams.get("region");
    if (region) u.searchParams.set("region", region.toLowerCase());
    return u.toString();
  } catch (_) {
    return fallback();
  }
}

/** /messenger_sync_create_queue payload. */
function buildSyncQueuePayload(session, seqId) {
  const userID = session && typeof session.getCurrentUserID === "function"
    ? session.getCurrentUserID()
    : str(session && session.userID);
  return {
    sync_api_version: 10,
    max_deltas_able_to_process: 1000,
    delta_batch_size: 500,
    encoding: "JSON",
    entity_fbid: userID,
    initial_titan_sequence_id: seqId,
    device_params: null
  };
}

function cookieKeysOf(cookieHeader) {
  if (!cookieHeader) return [];
  return String(cookieHeader)
    .split(";")
    .map((p) => p.split("=")[0].trim())
    .filter(Boolean);
}

/**
 * MQTT CONNECT options for the edge-chat gateway.
 *
 * ZK v2.9.85 CONNECT fix: MQTT 3.1 ("MQIsdp", version 3) and NO
 * password field. Live flip 2026-12-20: the WS upgrade
 * succeeded (ws-open) and the gateway then closed every
 * generation immediately (1000 "Bye", no CONNACK) — it was
 * rejecting the CONNECT itself. Byte-diffing against the
 * working nx engine's CONNECT (same cookie, connects fine)
 * showed ours diverged in exactly the CONNECT header: protocol
 * "MQTT"/4 instead of "MQIsdp"/3, and connect-flags 0xc2
 * instead of 0x82 — our `password: ""` set the password flag
 * and appended a zero-length password (mqtt-packet sets the
 * flag for any non-null password, empty string included).
 * edge-chat's web gateway speaks the 3.1 CONNECT shape with no
 * password field; that is what we now encode. (The v2.8.6
 * switch to 3.1.1 bundled this with a mobile-UA fix; the UA
 * was that round's real cure, and 3.1.1 + empty password
 * stayed as a latent rejection — ZK MQTT had never actually
 * reached CONNACK live.)
 *
 * ZK v2.8.7: the WS handshake must offer NO subprotocol —
 * edge-chat selects none, and a client that offered one aborts
 * ("Server sent no subprotocol"). The stream builder in
 * defaultConnect passes an empty protocol list; these options
 * only drive the MQTT CONNECT encoding.
 *
 * wsOptions reproduce a browser WS upgrade from facebook.com:
 * Origin/Referer, desktop UA, Accept-Language, sec-fetch hints,
 * and perMessageDeflate off (the gateway does not need it and
 * some edge paths mishandle the extension offer).
 */
function buildConnectOptions(session, cookieHeader) {
  const endpoint = buildEndpoint(session);
  let host = "edge-chat.facebook.com";
  try {
    host = new URL(endpoint).hostname || host;
  } catch (_) {
    /* keep default host */
  }
  const ua = mqttUserAgent(session);
  return {
    clientId: "mqttwsclient",
    username: JSON.stringify(buildUsername(session)),
    // ZK v2.9.85: no password key at all. An empty-string
    // password still sets the CONNECT password flag (mqtt-packet
    // checks != null) and appends a zero-length field, which
    // edge-chat rejects. Absent key = flag clear, as the
    // gateway expects.
    protocolId: "MQIsdp",
    protocolVersion: 3,
    clean: true,
    reconnectPeriod: 0,
    connectTimeout: 15000,
    keepalive: 60,
    reschedulePings: true,
    wsOptions: {
      headers: {
        Cookie: cookieHeader || "",
        Origin: "https://www.facebook.com",
        "User-Agent": ua,
        Referer: "https://www.facebook.com/",
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Fetch-Dest": "websocket",
        "Sec-Fetch-Mode": "websocket",
        "Sec-Fetch-Site": "same-site",
        Host: host
      },
      origin: "https://www.facebook.com",
      perMessageDeflate: false,
      protocolVersion: 13
    }
  };
}

// ---------- Lightspeed task transport (v2.9.37) ----------

const LS_APP_ID = "2220391788200892";
const LS_DEFAULT_VERSION_ID = "7214102258676893";
const LS_DEFAULT_TIMEOUT_MS = 15000;
// Task types whose /ls_resp arrival alone proves success (the
// ack carries no ids to extract).
const LS_GENERIC_ACK_TYPES = new Set([
  "delete_message",
  "change_nickname",
  "add_participants",
  "change_admin_status",
  "change_thread_image",
  "create_poll",
  "change_thread_emoji",
  "mute_thread",
  "rename_thread",
  "remove_participant",
  "create_group",
  "accept_message_request",
  "delete_thread",
  "update_poll",
  "block_user",
  "send_music",
  "call_to_actions",
  "generic_ls_task"
]);

function lsTimeoutError(taskType) {
  const err = new Error(`Lightspeed task ack timed out (${taskType || "generic_ls_task"})`);
  err.zkErrorClass = "network";
  err.code = "LS_ACK_TIMEOUT";
  return err;
}

function lsRejectedError(taskType) {
  const err = new Error(
    `Lightspeed ${taskType || "generic_ls_task"} ack contained no usable response (task likely rejected)`
  );
  err.zkErrorClass = "unknown";
  err.code = "LS_TASK_REJECTED";
  return err;
}

function lsNotConnectedError() {
  const err = new Error("MQTT not connected");
  err.zkErrorClass = "network";
  err.code = "MQTT_NOT_CONNECTED";
  return err;
}

function lsEpochId() {
  const high = BigInt(Date.now()) << 22n;
  const low = BigInt(Math.floor(Math.random() * 4194304));
  return String(high | low);
}

// First-time DMs and message-request threads embed the new
// message id inside replaceOptimisticMessage / insertMessage
// ops instead of the fixed ack positions; walk for them.
function walkLsMessageIds(node) {
  const out = { messageID: null, threadID: null };
  const seen = new WeakSet();
  const visit = (child) => {
    if (out.messageID != null && out.threadID != null) return;
    if (!child || typeof child !== "object") return;
    if (seen.has(child)) return;
    seen.add(child);
    if (Array.isArray(child) && child[0] === 5 && typeof child[1] === "string") {
      if (/optimisticmessage|insertmessage/i.test(child[1])) {
        if (child[3] != null && (typeof child[3] === "string" || typeof child[3] === "number")) {
          if (out.messageID == null) out.messageID = String(child[3]);
        } else if (child[2] && typeof child[2] === "object") {
          const cand = child[2].message_id || child[2].id || child[2].mid;
          if (cand != null && out.messageID == null) out.messageID = String(cand);
        }
      } else if (
        child[1] === "writeCTAIdToThreadsTable" &&
        Array.isArray(child[2]) &&
        child[2][0] === 19 &&
        child[2][1] != null
      ) {
        if (out.threadID == null) out.threadID = String(child[2][1]);
      }
    }
    const values = Array.isArray(child) ? child : Object.keys(child).map((k) => child[k]);
    for (const v of values) visit(v);
  };
  visit(node);
  return out;
}

function lsStepField(payload, index) {
  try {
    const v = payload.step[1][2][2][1][index];
    return v == null ? null : v;
  } catch (_) {
    return null;
  }
}

/**
 * Normalize a /ls_resp payload for one task type. Returns null
 * when the ack carries nothing usable (server rejected the
 * task) so the caller can fall back to a proven path.
 */
function extractLsAck(taskType, payload) {
  if (!payload || typeof payload !== "object") return null;
  try {
    switch (taskType) {
      case "send_message_mqtt": {
        let threadID = lsStepField(payload, 2);
        let messageID = lsStepField(payload, 3);
        let rawStep = null;
        try {
          rawStep = payload.step[1][2];
        } catch (_) { /* tolerant walk below */ }
        if (messageID == null || threadID == null) {
          const walked = walkLsMessageIds(payload);
          if (messageID == null) messageID = walked.messageID;
          if (threadID == null) threadID = walked.threadID;
        }
        if (messageID == null && threadID == null) return null;
        return {
          type: taskType,
          threadID: threadID == null ? null : String(threadID),
          messageID: messageID == null ? null : String(messageID),
          payload: rawStep
        };
      }
      case "set_message_reaction": {
        const mid = lsStepField(payload, 4);
        return { type: taskType, ack: true, mid: mid == null ? null : String(mid) };
      }
      case "edit_message": {
        const mid = lsStepField(payload, 2);
        return { type: taskType, ack: true, mid: mid == null ? null : String(mid) };
      }
      case "unsend_message": {
        let messageID = lsStepField(payload, 2);
        const body = lsStepField(payload, 4);
        if (messageID == null) messageID = walkLsMessageIds(payload).messageID;
        return {
          type: taskType,
          ack: true,
          messageID: messageID == null ? null : String(messageID),
          body: body == null ? null : String(body),
          raw: payload
        };
      }
      default:
        if (LS_GENERIC_ACK_TYPES.has(taskType)) return { type: taskType, ack: true, raw: payload };
        return null;
    }
  } catch (_) {
    return null;
  }
}


function createMqttListener(session, graphql, deps = {}) {
  const parseMqttPayload =
    (deps && deps.parseMqttPayload) || defaultEvents.parseMqttPayload;
  const diag = makeDiagLogger(deps);
  const tmsTimeoutMs = deps && deps.tmsTimeoutMs != null ? deps.tmsTimeoutMs : DEFAULT_TMS_TIMEOUT_MS;

  const state = {
    client: null,
    callback: null,
    generation: 0,
    stopped: true,
    connected: false,
    healthy: false,
    failed: false,
    deadNotified: false,
    stopNotified: false,
    seqId: null,
    syncToken: null,
    lastErrorClass: null,
    // ZK v2.8.6: raw WebSocket diagnostics for the current
    // generation (close code/reason, upgrade HTTP status,
    // negotiated subprotocol) so a pre-CONNACK close explains
    // itself in the log instead of "Network error".
    wsDiag: { closeCode: null, closeReason: "", upgradeStatus: null, protocol: "", error: "" },
    stopPromise: null,
    tmsTimer: null,
    pendingAcks: new Map(),
    recentAcks: new Map(),
    // ZK v2.9.37: Lightspeed task routing. request_id keys the
    // /ls_resp ack to its waiter; task ids increment per task so
    // the server never dedupes two distinct sends into one.
    pendingLsTasks: new Map(),
    lsReqNumber: 0,
    lsTaskNumber: 0,
    // ZK v2.9.86: parsed-event counter for the throttled
    // routing log (first 5 events per boot + any event whose
    // threadID normalized empty — the silent-drop signature).
    eventLogCount: 0
  };

  function clearTmsTimer() {
    if (state.tmsTimer) {
      clearTimeout(state.tmsTimer);
      state.tmsTimer = null;
    }
  }

  function options() {
    return (session && session.options) || {};
  }

  function currentUserID() {
    if (session && typeof session.getCurrentUserID === "function") {
      try {
        const id = session.getCurrentUserID();
        if (id) return String(id);
      } catch (_) {
        /* fall through */
      }
    }
    return str(session && session.userID);
  }

  function ensureClientID() {
    return ensureClientIdOf(session);
  }

  function ensureSessionId() {
    return ensureSessionIdOf(session);
  }

  function buildEndpointLocal() {
    return buildEndpoint(session);
  }

  function endpointDiag(endpoint) {
    try {
      const u = new URL(endpoint);
      const region = u.searchParams.get("region") || "none";
      return `host=${u.hostname} path=${u.pathname} region=${region} sid=${u.searchParams.has("sid") ? "yes" : "no"} cid=${u.searchParams.has("cid") ? "yes" : "no"}`;
    } catch (_) {
      return "host=unknown";
    }
  }

  async function cookieHeader(endpoint) {
    // ZK v2.8.6: compute the header for the edge-chat host (what a
    // browser sends to that origin: domain cookies for
    // facebook.com), falling back to the www header and then the
    // full appstate pairs. The full exported cookie set rides
    // along — the jar holds it since v2.8.4.
    let host = "edge-chat.facebook.com";
    try {
      host = new URL(endpoint || buildEndpointLocal()).hostname || host;
    } catch (_) {
      /* keep default host */
    }
    const urls = [`https://${host}/`, "https://www.facebook.com/"];
    for (const url of urls) {
      try {
        if (session.jar && typeof session.jar.headerFor === "function") {
          const value = await session.jar.headerFor(url);
          if (value) return String(value);
        }
      } catch (_) {
        /* try next source */
      }
      try {
        if (session.jar && typeof session.jar.getCookieString === "function") {
          const value = await session.jar.getCookieString(url);
          if (value) return String(value);
        }
      } catch (_) {
        /* try next source */
      }
    }
    try {
      if (typeof session.getAppState === "function") {
        const appState = session.getAppState() || [];
        const pairs = appState
          .filter((c) => c && (c.key || c.name) && c.value != null && String(c.value) !== "")
          .map((c) => `${c.key || c.name}=${c.value}`);
        if (pairs.length) return pairs.join("; ");
      }
    } catch (_) {
      /* no cookie header available */
    }
    return "";
  }

  function wsDiagText() {
    const d = state.wsDiag || {};
    return (
      `wsCloseCode=${d.closeCode != null ? d.closeCode : "none"} ` +
      `wsReason=${d.closeReason || "none"} ` +
      `upgradeStatus=${d.upgradeStatus != null ? d.upgradeStatus : "none"} ` +
      `wsProtocol=${d.protocol || "none"}`
    );
  }

  function attachWsDiag(socket, gen) {
    socket.on("open", () => {
      state.wsDiag.protocol = socket.protocol || "";
      diag(`mqtt step=ws-open gen=${gen} wsProtocol=${state.wsDiag.protocol || "none"}`);
    });
    socket.on("close", (code, reason) => {
      state.wsDiag.closeCode = code != null ? code : null;
      state.wsDiag.closeReason = scrubShort(reason ? reason.toString() : "");
      diag(`mqtt step=ws-close gen=${gen} ${wsDiagText()}`);
    });
    socket.on("unexpected-response", (req, res) => {
      state.wsDiag.upgradeStatus = res && res.statusCode ? res.statusCode : null;
      const headerNames = res && res.headers ? Object.keys(res.headers).slice(0, 20).join(",") : "none";
      diag(`mqtt step=ws-upgrade-rejected gen=${gen} upgradeStatus=${state.wsDiag.upgradeStatus != null ? state.wsDiag.upgradeStatus : "none"} headerNames=${headerNames}`);
      try {
        if (req) req.destroy();
      } catch (_) {
        /* socket teardown continues via close */
      }
      try {
        socket.terminate();
      } catch (_) {
        /* ignore */
      }
    });
    socket.on("error", (err) => {
      const message = scrubShort((err && (err.message || err.error)) || err);
      state.wsDiag.error = message;
      const m = /unexpected server response:\s*(\d{3})/i.exec(message);
      if (m) state.wsDiag.upgradeStatus = Number(m[1]);
      diag(`mqtt step=ws-error gen=${gen} msg=${message} ${wsDiagText()}`);
    });
  }

  function defaultConnect(endpoint, connectOptions, gen) {
    const mqtt = require("mqtt");
    // Custom stream builder so the raw ws socket's close code /
    // upgrade status reach the diagnostics.
    //
    // ZK v2.8.7 subprotocol fix: edge-chat does NOT negotiate a
    // Sec-WebSocket-Protocol. Offering "mqtt" (what mqtt.js's own
    // builder and our v2.8.6 builder did) makes the ws client
    // abort the handshake with "Server sent no subprotocol"
    // (live: wsCloseCode=1006, wsProtocol=none on every
    // generation). Passing an EMPTY protocol list makes ws omit
    // the Sec-WebSocket-Protocol header entirely, so a server
    // that selects none completes the handshake. MQTT 3.1.1
    // CONNECT encoding is unaffected (protocolId/protocolVersion
    // in connectOptions still drive mqtt-packet).
    const WS = require("ws");
    if (typeof mqtt.MqttClient !== "function" || typeof WS.createWebSocketStream !== "function") {
      const err = new Error("MQTT WebSocket transport unavailable (ws/MqttClient missing)");
      err.zkErrorClass = "network";
      err.code = "WS_TRANSPORT_UNAVAILABLE";
      throw err;
    }
    const streamBuilder = () => {
      const socket = new WS(endpoint, [], connectOptions.wsOptions);
      attachWsDiag(socket, gen);
      const stream = WS.createWebSocketStream(socket);
      socket.on("close", () => {
        try {
          stream.destroy();
        } catch (_) {
          /* stream already gone */
        }
      });
      return stream;
    };
    return new mqtt.MqttClient(streamBuilder, connectOptions);
  }

  function mqttConnectFn(gen) {
    if (deps && typeof deps.mqttConnect === "function") return deps.mqttConnect;
    if (deps && deps.mqtt && typeof deps.mqtt.connect === "function") {
      return deps.mqtt.connect.bind(deps.mqtt);
    }
    // Lazy require so tests can inject a fake without the mqtt package.
    return (endpoint, connectOptions) => defaultConnect(endpoint, connectOptions, gen);
  }

  function seqIdFromResult(result) {
    if (result == null) return null;
    if (typeof result === "number" || typeof result === "string") {
      return String(result) !== "" ? String(result) : null;
    }
    if (typeof result === "object") {
      const candidates = [
        result.seqId,
        result.seqID,
        result.seq_id,
        result.irisSeqId,
        result.data && (result.data.seqId || result.data.seqID),
        result.payload && (result.payload.seqId || result.payload.seqID)
      ];
      for (const c of candidates) {
        if (c != null && String(c) !== "") return String(c);
      }
    }
    return null;
  }

  async function resolveSeqId() {
    let fromGraphql = null;
    try {
      if (graphql && typeof graphql.getSeqID === "function") {
        fromGraphql = seqIdFromResult(await graphql.getSeqID(session));
      } else if (graphql && typeof graphql.getSeqIDWithRaw === "function") {
        fromGraphql = seqIdFromResult(await graphql.getSeqIDWithRaw(session));
      }
    } catch (err) {
      // Session-dead errors must surface (account_inactive); a
      // transient GraphQL failure can still sync from a known seq id.
      const cls = classifyMqttError(err).class;
      const d = (err && err.zkDiag) || {};
      diag(
        `mqtt step=getSeqID ok=no class=${cls} fbCode=${d.fbCode != null ? d.fbCode : (err && err.code != null ? err.code : "none")} ` +
        `httpStatus=${d.httpStatus != null ? d.httpStatus : (err && err.statusCode) || 0} shape=${d.shape || "unknown"}`
      );
      const hasFallback =
        session.irisSeqId != null && String(session.irisSeqId) !== "";
      if (cls === "auth" || cls === "checkpoint" || !hasFallback) throw err;
      diag("mqtt step=getSeqID fallback=session-irisSeqId");
      return String(session.irisSeqId);
    }
    if (fromGraphql) {
      diag("mqtt step=getSeqID ok=yes source=graphql");
      return fromGraphql;
    }
    if (session.irisSeqId != null && String(session.irisSeqId) !== "") {
      diag("mqtt step=getSeqID ok=yes source=session-irisSeqId");
      return String(session.irisSeqId);
    }
    diag("mqtt step=getSeqID ok=no class=unknown fbCode=none httpStatus=0 shape=none");
    return null;
  }

  function subscribeTopics(client) {
    // Fire-and-forget like the proven legacy listener: the sync
    // queue publish must not wait on SUBACKs (the gateway does not
    // SUBACK every topic promptly, and blocking here starved the
    // sync queue). Failures surface in diagnostics only.
    try {
      client.subscribe(SUBSCRIBE_TOPICS, (err, granted) => {
        if (err) {
          diag(`mqtt step=subscribe ok=no class=${classifyMqttError(err).class} msg=${scrubShort(err.message || err.error)}`);
          return;
        }
        const denied = Array.isArray(granted)
          ? granted.filter((g) => g && (g.qos === 128 || g.qos === 0x80)).map((g) => g.topic)
          : [];
        diag(`mqtt step=subscribe ok=yes topics=${SUBSCRIBE_TOPICS.length} denied=${denied.length ? denied.join(",") : "none"}`);
      });
    } catch (err) {
      diag(`mqtt step=subscribe ok=no class=${classifyMqttError(err).class} msg=${scrubShort(err.message || err.error)}`);
    }
  }

  function publishRaw(client, topic, payload, opts) {
    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (err) => {
        if (settled) return;
        settled = true;
        if (err) reject(err);
        else resolve();
      };
      try {
        const result = client.publish(topic, payload, opts || { qos: 0 }, (err) =>
          done(err || null)
        );
        if (result && typeof result.then === "function") {
          result.then(() => done(null), (err) => done(err));
        } else if (client.publish.length < 4) {
          done(null);
        }
      } catch (err) {
        done(err);
      }
    });
  }

  function notifyReady(gen) {
    if (gen !== state.generation || state.stopped || state.healthy) return;
    clearTmsTimer();
    state.healthy = true;
    diag(`mqtt step=t_ms ok=yes gen=${gen}`);
    zkErrors.setSessionState("live", null);
    if (typeof state.callback === "function") {
      try {
        state.callback({ type: "ready" });
      } catch (_) {
        /* listener callbacks must not break the MQTT loop */
      }
    }
  }

  function deliverEvent(gen, event) {
    if (gen !== state.generation || state.stopped) return;
    if (typeof state.callback !== "function") return;
    try {
      state.callback(null, event);
    } catch (_) {
      /* listener callbacks must not break the MQTT loop */
    }
  }

  function shouldDeliver(event) {
    return shouldDeliverEvent(event, currentUserID(), options());
  }

  // ---------- ack tracking ----------

  function rememberAck(id, ack) {
    if (!id) return;
    state.recentAcks.set(String(id), { ack, at: Date.now() });
    while (state.recentAcks.size > RECENT_ACK_CAP) {
      const oldest = state.recentAcks.keys().next().value;
      state.recentAcks.delete(oldest);
    }
  }

  function resolveAck(id, ack) {
    const key = String(id);
    rememberAck(key, ack);
    const pending = state.pendingAcks.get(key);
    if (pending) {
      state.pendingAcks.delete(key);
      clearTimeout(pending.timer);
      pending.resolve(ack);
    }
  }

  function collectAckFields(obj, out, depth) {
    if (!obj || typeof obj !== "object" || depth > 4) return;
    const offline =
      obj.offline_threading_id || obj.offlineThreadingId || obj.offline_threading_ids;
    if (offline != null) {
      (Array.isArray(offline) ? offline : [offline]).forEach((v) => {
        if (v != null && String(v) !== "") out.offlineIds.push(String(v));
      });
    }
    const messageId = obj.message_id || obj.messageId || obj.messageID;
    if (messageId != null && String(messageId) !== "") {
      out.messageIds.push(String(messageId));
    }
    if (obj.messageId == null && obj.mid != null) out.messageIds.push(String(obj.mid));
    for (const key of Object.keys(obj)) {
      const value = obj[key];
      if (value && typeof value === "object") collectAckFields(value, out, depth + 1);
    }
  }

  function detectAcks(topic, data) {
    if (!data || typeof data !== "object") return;
    const fields = { offlineIds: [], messageIds: [] };
    collectAckFields(data, fields, 0);
    const ackMessageID = fields.messageIds[0] || "";
    let matched = false;
    for (const offlineId of fields.offlineIds) {
      if (state.pendingAcks.has(offlineId)) {
        resolveAck(offlineId, {
          messageID: ackMessageID || offlineId,
          offlineThreadingId: offlineId,
          timestamp: Date.now()
        });
        matched = true;
      } else {
        rememberAck(offlineId, {
          messageID: ackMessageID || offlineId,
          offlineThreadingId: offlineId,
          timestamp: Date.now()
        });
      }
    }
    // A /t_sr send response with a message id but no offline id can
    // only be attributed safely when exactly one send is in flight.
    if (!matched && topic === "/t_sr" && ackMessageID && state.pendingAcks.size === 1) {
      const onlyId = state.pendingAcks.keys().next().value;
      resolveAck(onlyId, {
        messageID: ackMessageID,
        offlineThreadingId: onlyId,
        timestamp: Date.now()
      });
    }
  }

  function waitForAck(offlineId, timeoutMs) {
    const key = String(offlineId);
    const timeout = timeoutMs != null ? timeoutMs : DEFAULT_ACK_TIMEOUT_MS;
    const recent = state.recentAcks.get(key);
    if (recent && Date.now() - recent.at < RECENT_ACK_TTL_MS) {
      return Promise.resolve(recent.ack);
    }
    if (state.pendingAcks.has(key)) {
      return state.pendingAcks.get(key).promise;
    }
    let resolveFn;
    let rejectFn;
    const promise = new Promise((resolve, reject) => {
      resolveFn = resolve;
      rejectFn = reject;
    });
    // Deliberately ref'd: a send awaiting its ack must always settle.
    const timer = setTimeout(() => {
      state.pendingAcks.delete(key);
      rejectFn(ackTimeoutError());
    }, timeout);
    state.pendingAcks.set(key, { resolve: resolveFn, reject: rejectFn, timer, promise });
    return promise;
  }

  function rejectAllAcks(err) {
    for (const pending of state.pendingAcks.values()) {
      clearTimeout(pending.timer);
      pending.reject(err);
    }
    state.pendingAcks.clear();
  }

  // Lightspeed helpers live at module scope (below);
  // the transport closures follow.

  function rejectAllLsTasks(err) {
    for (const pending of state.pendingLsTasks.values()) {
      clearTimeout(pending.timer);
      pending.reject(err);
    }
    state.pendingLsTasks.clear();
  }

  function handleLsResp(data) {
    if (!data || typeof data !== "object") return;
    const requestId = data.request_id;
    if (requestId == null) return;
    const key = String(requestId);
    const pending = state.pendingLsTasks.get(key);
    if (!pending) return;
    state.pendingLsTasks.delete(key);
    clearTimeout(pending.timer);
    let payload = data.payload;
    if (typeof payload === "string") {
      try {
        payload = JSON.parse(payload);
      } catch (_) {
        payload = null;
      }
    }
    const ack = extractLsAck(pending.taskType, payload);
    if (ack == null) {
      diag(`mqtt step=ls-task type=${pending.taskType} ok=no req=${key} class=unknown msg=ack-unusable`);
      pending.reject(lsRejectedError(pending.taskType));
      return;
    }
    diag(`mqtt step=ls-task type=${pending.taskType} ok=yes req=${key}`);
    pending.resolve({ ...ack, reqID: requestId });
  }

  /**
   * Publish one Lightspeed task batch and await its /ls_resp ack.
   * opts: { taskType, tasks: [{label, payload, queue_name,
   * task_id?, failure_count}], versionId?, appId?, dataTraceId?,
   * timeoutMs? }. Task ids are reassigned incrementally (a fixed
   * id across attempts risks server-side dedupe). The ack waiter
   * registers BEFORE publishing so a fast response cannot race
   * past it.
   */
  function publishLsTask(opts) {
    return new Promise((resolve, reject) => {
      const o = opts && typeof opts === "object" ? opts : {};
      const tasksIn = Array.isArray(o.tasks) ? o.tasks : o.tasks ? [o.tasks] : [];
      if (!tasksIn.length) {
        const err = new Error("publishLsTask: tasks required");
        err.zkErrorClass = "validation";
        reject(err);
        return;
      }
      const client = state.client;
      if (!client || state.stopped || state.failed || !isConnected()) {
        reject(lsNotConnectedError());
        return;
      }
      const taskType = o.taskType || "generic_ls_task";
      const requestId = ++state.lsReqNumber;
      const tasks = tasksIn.map((t) => ({
        ...(t && typeof t === "object" ? t : {}),
        task_id: ++state.lsTaskNumber
      }));
      const inner = {
        tasks,
        epoch_id: lsEpochId(),
        version_id: o.versionId != null ? String(o.versionId) : LS_DEFAULT_VERSION_ID
      };
      if (o.dataTraceId !== undefined) inner.data_trace_id = o.dataTraceId;
      const content = {
        app_id: o.appId != null ? String(o.appId) : LS_APP_ID,
        payload: JSON.stringify(inner),
        request_id: requestId,
        type: 3
      };
      const timeoutMs =
        Number(o.timeoutMs) > 0
          ? Number(o.timeoutMs)
          : Number(deps && deps.lsTaskTimeoutMs) > 0
            ? Number(deps.lsTaskTimeoutMs)
            : LS_DEFAULT_TIMEOUT_MS;
      let settled = false;
      const finish = (fn, arg) => {
        if (settled) return;
        settled = true;
        state.pendingLsTasks.delete(String(requestId));
        fn(arg);
      };
      const timer = setTimeout(() => {
        diag(`mqtt step=ls-task type=${taskType} ok=no req=${requestId} class=network msg=ack-timeout`);
        finish(reject, lsTimeoutError(taskType));
      }, timeoutMs);
      if (typeof timer.unref === "function") timer.unref();
      state.pendingLsTasks.set(String(requestId), {
        taskType,
        timer,
        resolve: (v) => finish(resolve, v),
        reject: (e) => finish(reject, e)
      });
      publishRaw(client, "/ls_req", JSON.stringify(content), { qos: 1 }).catch((err) => {
        diag(`mqtt step=ls-task type=${taskType} ok=no req=${requestId} class=network msg=publish-failed`);
        const wrapped = err && err.zkErrorClass ? err : (() => {
          const e = new Error(`Lightspeed publish failed: ${scrubShort((err && (err.message || err.error)) || err)}`);
          e.zkErrorClass = "network";
          e.code = "LS_PUBLISH_FAILED";
          return e;
        })();
        finish(reject, wrapped);
      });
    });
  }

  /**
   * Type-4 Lightspeed signal (fire-and-forget, e.g. typing
   * label 3): no ack is awaited; resolves once published.
   * opts: { appId?, label, payload (object), version }.
   */
  function publishLsSignal(opts) {
    const o = opts && typeof opts === "object" ? opts : {};
    const client = state.client;
    if (!client || state.stopped || state.failed || !isConnected()) {
      return Promise.reject(lsNotConnectedError());
    }
    const content = {
      app_id: o.appId != null ? String(o.appId) : LS_APP_ID,
      payload: JSON.stringify({
        label: String(o.label == null ? "" : o.label),
        payload: JSON.stringify(o.payload || {}),
        version: o.version != null ? String(o.version) : LS_DEFAULT_VERSION_ID
      }),
      request_id: ++state.lsReqNumber,
      type: 4
    };
    return publishRaw(client, "/ls_req", JSON.stringify(content), { qos: 1 });
  }

  // ---------- lifecycle ----------

  function endClient(client) {
    return new Promise((resolve) => {
      if (!client || typeof client.end !== "function") {
        resolve();
        return;
      }
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(cap);
        resolve();
      };
      // Deliberately ref'd so the stop promise always settles.
      const cap = setTimeout(done, 5000);
      try {
        if (client.end.length >= 2) client.end(false, done);
        else if (client.end.length === 1) client.end(done);
        else {
          client.end();
          done();
        }
      } catch (_) {
        done();
      }
    });
  }

  function teardown(gen) {
    clearTmsTimer();
    const client = state.client;
    state.client = null;
    state.connected = false;
    state.generation += 1;
    rejectAllAcks(stoppedError());
    rejectAllLsTasks(stoppedError());
    return endClient(client);
  }

  function handleFatal(gen, err) {
    if (gen !== state.generation || state.stopped) return;
    if (state.deadNotified || state.stopNotified) return;
    const classified = classifyMqttError(err);
    const d = (err && err.zkDiag) || {};
    diag(
      `mqtt step=fatal gen=${gen} class=${classified.class} code=${classified.code != null ? classified.code : "none"} ` +
      `httpStatus=${d.httpStatus != null ? d.httpStatus : (err && err.statusCode) || 0} healthy=${state.healthy ? "yes" : "no"} ${wsDiagText()} msg=${scrubShort(classified.message)}`
    );
    state.lastErrorClass = classified.class;
    state.failed = true;
    if (classified.class === "auth" || classified.class === "checkpoint") {
      state.deadNotified = true;
      zkErrors.setSessionState("dead", classified.class);
      if (typeof state.callback === "function") {
        try {
          state.callback({
            type: "account_inactive",
            reason: classified.class === "checkpoint" ? "login_blocked" : "not_logged_in",
            error: classified.message
          });
        } catch (_) {
          /* ignore callback errors */
        }
      }
    } else {
      state.stopNotified = true;
      if (typeof state.callback === "function") {
        try {
          state.callback({ type: "stop_listen", error: classified.message });
        } catch (_) {
          /* ignore callback errors */
        }
      }
    }
    teardown(gen);
  }

  function trackSyncFields(data) {
    if (!data || typeof data !== "object") return;
    const seq =
      data.seqId != null
        ? data.seqId
        : data.seqID != null
          ? data.seqID
          : data.firstDeltaSeqId != null
            ? data.firstDeltaSeqId
            : data.lastDeltaSeqId;
    if (seq != null && String(seq) !== "") state.seqId = String(seq);
    const token = data.syncToken != null ? data.syncToken : data.sync_token;
    if (token != null && String(token) !== "") state.syncToken = String(token);
  }

  function handleMessage(gen, topic, payload) {
    if (gen !== state.generation || state.stopped) return;
    let data = null;
    try {
      const text = Buffer.isBuffer(payload) ? payload.toString("utf8") : String(payload);
      data = JSON.parse(text);
    } catch (_) {
      data = null;
    }
    if (data != null) {
      detectAcks(topic, data);
      if (topic === "/t_ms") trackSyncFields(data);
    }
    if (topic === "/ls_resp") {
      // Lightspeed acks route to their task waiters only; they
      // are not GoatBot events.
      handleLsResp(data);
      return;
    }
    if (topic === "/t_ms") {
      // Any parseable /t_ms payload proves the sync queue is live
      // (the legacy listener treats the first /t_ms the same way);
      // requiring a deltas array here left healthy sessions
      // unmarked when the first sync frame carried none.
      if (data == null || typeof data !== "object") return;
      notifyReady(gen);
    }
    let events = [];
    try {
      events = parseMqttPayload(topic, payload, session) || [];
    } catch (_) {
      events = [];
    }
    for (const event of events) {
      if (!event) continue;
      // ZK v2.9.86: prove routing from the log — thread,
      // sender and type for the first 5 parsed events of the
      // boot, plus every event whose threadID came out empty
      // (the handler drops those silently, so they must never
      // be invisible again).
      const thread = event.threadID != null ? String(event.threadID) : "";
      if (state.eventLogCount < 5 || thread === "") {
        diag(
          `event thread=${thread || "EMPTY"} sender=${str(event.senderID || event.author || event.userID) || "none"} type=${event.type || "?"}`
        );
      }
      state.eventLogCount += 1;
      // ZK v2.9.88: reactions and log events are low-volume
      // and were silently misrouted before — always log the
      // exact values the handlers compare (reaction emoji +
      // reactor/author ids; logMessageType) so a live miss
      // is visible in one line.
      if (event.type === "message_reaction") {
        diag(
          `reaction emoji=${event.reaction || "none"} reactionID=${event.reactionID != null ? event.reactionID : "none"} sender=${str(event.senderID) || "none"} user=${str(event.userID) || "none"} thread=${thread || "EMPTY"} messageID=${str(event.messageID) || "none"}`
        );
      } else if (event.type === "message_reply") {
        // ZK v3.0.1: replies drive bump + every number-reply
        // flow; log the resolved target so a live miss (empty
        // target) is visible in one line.
        const replyTarget = str(
          (event.messageReply && event.messageReply.messageID) || event.replyToMessageId
        );
        diag(
          `reply target=${replyTarget || "EMPTY"} sender=${str(event.senderID) || "none"} thread=${thread || "EMPTY"} messageID=${str(event.messageID) || "none"}`
        );
      } else if (event.type === "event") {
        diag(
          `log type=${event.logMessageType || "none"} author=${str(event.author || event.senderID) || "none"} thread=${thread || "EMPTY"}`
        );
      }
      if (shouldDeliver(event)) deliverEvent(gen, event);
    }
  }

  async function onConnect(gen, client, packet) {
    if (gen !== state.generation || state.stopped) return;
    state.connected = true;
    const returnCode = packet && packet.returnCode != null ? packet.returnCode : 0;
    const sessionPresent = Boolean(packet && packet.sessionPresent);
    // ZK v2.9.85: log the CONNACK verdict explicitly — return
    // code plus the CONNACK flags (session-present is the only
    // flag bit the gateway sets) — so a re-flip proves CONNECT
    // acceptance from one line.
    diag(
      `mqtt step=connack gen=${gen} ok=${returnCode === 0 ? "yes" : "no"} returnCode=${returnCode} ` +
      `sessionPresent=${sessionPresent ? "yes" : "no"} flags=0x${sessionPresent ? "01" : "00"}`
    );
    if (returnCode !== 0) {
      const err = new Error(`MQTT connection refused (connack ${returnCode})`);
      err.returnCode = returnCode;
      handleFatal(gen, err);
      return;
    }
    // seqId was resolved BEFORE connecting (legacy order): a
    // getSeqID failure now surfaces with its real class instead of
    // racing a half-open MQTT client.
    const seqId = state.seqId;
    try {
      subscribeTopics(client);
      if (gen !== state.generation || state.stopped) return;
      await publishRaw(
        client,
        SYNC_QUEUE_TOPIC,
        JSON.stringify(buildSyncQueuePayload(session, seqId)),
        { qos: 1, retain: false }
      );
      diag(`mqtt step=sync-queue ok=yes gen=${gen} seq=${seqId != null ? "yes" : "no"}`);
      const chatOn = options().online !== false;
      await publishRaw(client, "/foreground_state", JSON.stringify({ foreground: chatOn }), { qos: 1 });
      await publishRaw(client, "/set_client_settings", JSON.stringify({ make_user_available_when_in_foreground: true }), { qos: 1 });
    } catch (err) {
      handleFatal(gen, err);
      return;
    }
    if (gen !== state.generation || state.stopped) return;
    clearTmsTimer();
    state.tmsTimer = setTimeout(() => {
      if (gen !== state.generation || state.stopped || state.healthy) return;
      diag(`mqtt step=t_ms ok=no gen=${gen} class=network msg=no sync payload within ${tmsTimeoutMs}ms`);
      const err = new Error("tms_timeout: no /t_ms sync payload");
      err.zkErrorClass = "network";
      err.code = "TMS_TIMEOUT";
      handleFatal(gen, err);
    }, tmsTimeoutMs);
    if (typeof state.tmsTimer.unref === "function") state.tmsTimer.unref();
  }

  function listen(callback) {
    if (typeof callback === "function") state.callback = callback;
    if (state.client && !state.stopped) {
      // Already listening: adopt the new callback, keep the client.
      return listener;
    }
    state.generation += 1;
    const gen = state.generation;
    state.stopped = false;
    state.healthy = false;
    state.failed = false;
    state.deadNotified = false;
    state.stopNotified = false;
    // Serialize behind an in-flight stop: a new client must not
    // connect while the previous one is still ending (the v2.3.6
    // race this engine must not reintroduce).
    const pendingStop = state.stopPromise;
    state.stopPromise = null;

    const start = async () => {
      // Resolve the seq id BEFORE dialling MQTT (legacy order).
      // v2.7.1 connected first and resolved inside onConnect, so a
      // getSeqID failure tore down a live client and surfaced only
      // as a generic network stop_listen ~1s later.
      let seqId;
      try {
        seqId = await resolveSeqId();
      } catch (err) {
        handleFatal(gen, err);
        return;
      }
      if (gen !== state.generation || state.stopped) return;
      if (seqId == null) {
        const err = new Error("Sequence ID not found in GraphQL response");
        err.zkErrorClass = "unknown";
        err.code = "SEQ_NOT_FOUND";
        handleFatal(gen, err);
        return;
      }
      state.seqId = seqId;

      let client;
      try {
        state.wsDiag = { closeCode: null, closeReason: "", upgradeStatus: null, protocol: "", error: "" };
        const endpoint = buildEndpointLocal();
        const cookie = await cookieHeader(endpoint);
        const connectOptions = buildConnectOptions(session, cookie);
        const keys = cookieKeysOf(cookie);
        diag(
          `mqtt step=connect-params ${endpointDiag(endpoint)} cookie=${cookie ? "yes" : "no"} ` +
          `cookieKeys=${keys.length ? keys.join(",") : "none"} ` +
          `ua=${isMobileUserAgent(options().userAgent) ? "desktop-fallback" : "session"} subprotocol=none ` +
          `protocol=mqisdp3 password=none aid=${MQTT_WEB_APP_ID} usernameKeys=${Object.keys(buildUsername(session)).join(",")}`
        );
        if (gen !== state.generation || state.stopped) return;
        const connect = mqttConnectFn(gen);
        diag(`mqtt step=connect gen=${gen} ${endpointDiag(endpoint)}`);
        client = connect(endpoint, connectOptions);
      } catch (err) {
        handleFatal(gen, err);
        return;
      }
      if (gen !== state.generation || state.stopped) {
        endClient(client);
        return;
      }
      state.client = client;
      client.on("connect", (packet) => {
        onConnect(gen, client, packet).catch((err) => handleFatal(gen, err));
      });
      client.on("message", (topic, payload) => handleMessage(gen, topic, payload));
      client.on("error", (err) => {
        const c = classifyMqttError(err);
        const message = scrubShort((err && (err.message || err.error)) || err);
        const m = /unexpected server response:\s*(\d{3})/i.exec(message);
        if (m) state.wsDiag.upgradeStatus = Number(m[1]);
        diag(`mqtt step=error gen=${gen} class=${c.class} code=${c.code != null ? c.code : "none"} msg=${message} ${wsDiagText()}`);
        handleFatal(gen, err);
      });
      client.on("close", () => {
        if (gen !== state.generation || state.stopped) return;
        state.connected = false;
        diag(`mqtt step=close gen=${gen} healthy=${state.healthy ? "yes" : "no"} ${wsDiagText()}`);
        handleFatal(
          gen,
          new Error(
            state.healthy
              ? "MQTT connection closed"
              : "MQTT connection closed before sync"
          )
        );
      });
      client.on("disconnect", (packet) => {
        const reason = packet && packet.reasonCode != null ? packet.reasonCode : "none";
        diag(`mqtt step=disconnect gen=${gen} reasonCode=${reason}`);
      });
      client.on("offline", () => {
        if (gen === state.generation) state.connected = false;
      });
    };
    if (pendingStop) pendingStop.then(start, start);
    else start();

    return listener;
  }

  function stopListening(cb) {
    if (state.stopPromise) {
      if (typeof cb === "function") state.stopPromise.then(() => cb(), () => cb());
      return state.stopPromise;
    }
    state.stopped = true;
    clearTmsTimer();
    const client = state.client;
    state.client = null;
    state.connected = false;
    state.generation += 1;
    rejectAllAcks(stoppedError());
    rejectAllLsTasks(stoppedError());
    state.stopPromise = endClient(client).then(() => {
      state.healthy = false;
    });
    if (typeof cb === "function") {
      state.stopPromise.then(() => cb(), () => cb());
    }
    return state.stopPromise;
  }

  function stopListeningAsync() {
    return stopListening();
  }

  function isConnected() {
    if (!state.client || state.stopped || state.failed) return false;
    if (typeof state.client.connected === "boolean") return state.client.connected;
    return state.connected;
  }

  function publish(topic, payload, opts, cb) {
    if (typeof opts === "function") {
      cb = opts;
      opts = undefined;
    }
    const promise = (async () => {
      const client = state.client;
      if (!client || state.stopped || state.failed) {
        const err = new Error("MQTT not connected");
        err.zkErrorClass = "network";
        err.code = "MQTT_NOT_CONNECTED";
        throw err;
      }
      const body =
        payload == null
          ? ""
          : typeof payload === "string" || Buffer.isBuffer(payload)
            ? payload
            : JSON.stringify(payload);
      await publishRaw(client, topic, body, opts || { qos: 0 });
    })();
    if (typeof cb === "function") {
      promise.then(() => cb(null), (err) => cb(err));
    }
    return promise;
  }

  function getState() {
    return {
      connected: isConnected(),
      healthy: state.healthy,
      stopped: state.stopped,
      failed: state.failed,
      seqId: state.seqId,
      hasSyncToken: Boolean(state.syncToken),
      generation: state.generation,
      pendingAcks: state.pendingAcks.size,
      pendingLsTasks: state.pendingLsTasks.size,
      lastErrorClass: state.lastErrorClass
    };
  }

  const listener = {
    listen,
    stopListening,
    stopListeningAsync,
    isConnected,
    isMqttConnected: isConnected,
    publish,
    waitForAck,
    publishLsTask,
    lsTask: publishLsTask,
    publishLsSignal,
    getState,
    getClient() {
      return state.client;
    }
  };

  return listener;
}

module.exports = {
  createMqttListener,
  SUBSCRIBE_TOPICS,
  SYNC_QUEUE_TOPIC,
  MQTT_WEB_APP_ID,
  buildUsername,
  buildEndpoint,
  buildSyncQueuePayload,
  buildConnectOptions,
  mqttUserAgent,
  isMobileUserAgent,
  cookieKeysOf,
  classifyMqttError,
  extractLsAck,
  walkLsMessageIds,
  eventActorID,
  shouldDeliverEvent
};
