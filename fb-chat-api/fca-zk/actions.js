"use strict";

/**
 * FCA ZK engine (original, by ZK Zihad) — thread/message actions.
 *
 * Actions are Mercury-style form POSTs through the Part A http
 * layer, with the callback/promise duality GoatBot expects. IDs are
 * validated up front, Facebook error payloads are classified through
 * ../src/zkErrors, and session-dead classes mark the shared session
 * state so the session guard can react. No credential material is
 * ever logged or embedded in errors.
 *
 * ZK v2.9.37: reactions (LS label 29), unsend (LS label 33) and
 * markAsRead (/mark_thread) run natively over the Lightspeed
 * transport when it is connected, with the Mercury forms as
 * fallbacks. Auth/checkpoint/rate-limit verdicts never fall back
 * (a second doomed request only adds session churn); the LS
 * operations are idempotent on re-application, so a network-class
 * fallback cannot double-apply.
 *
 * Endpoints are best-effort protocol facts; where Facebook has no
 * stable web endpoint (markAsDelivered, changeAvatar,
 * changeAdminStatus, createNewGroup) the closest Mercury form is
 * used and failures surface as classified errors rather than being
 * swallowed.
 */

const zkErrors = require("../src/zkErrors");

const BASE = "https://www.facebook.com";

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

function createActions(session, http, graphql, sendHelpers) {
  // graphql is part of the factory contract; these actions are
  // Mercury form posts and do not need it today.
  void graphql;

  let senderCache = null;
  function uploadAttachment(attachment) {
    if (sendHelpers && typeof sendHelpers.uploadAttachment === "function") {
      return sendHelpers.uploadAttachment(attachment);
    }
    if (!senderCache) {
      senderCache = require("./send").createSender(session, http, graphql, () => null);
    }
    return senderCache.uploadAttachment(attachment);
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

  function commonForm(extra) {
    const fields = extra || {};
    let form = null;
    const builder =
      (http && typeof http.buildCommonForm === "function" && http.buildCommonForm) || null;
    if (builder) {
      try {
        // Part A's client exposes a session-bound buildCommonForm(extra);
        // the module-level builder is buildCommonForm(session, extra).
        form = builder.length >= 2 ? builder(session, {}) : builder({});
        if (!form || typeof form !== "object") form = null;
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

  // Facebook numeric codes whose payload carries no text of
  // its own; the legacy Mercury wire names them (nickname
  // codes 1545014/1357031 come from the upstream
  // changeNickname handler).
  const KNOWN_FB_ERROR_TEXTS = {
    1545014: "Trying to change nickname of user isn't in thread",
    1357031:
      "Trying to change user nickname of a thread that doesn't exist. Have at least one message in the thread before trying to change the user nickname."
  };

  function fbErrorFrom(parsed) {
    if (!parsed || typeof parsed !== "object") return null;
    const candidates = [parsed, parsed.payload].filter(
      (c) => c && typeof c === "object"
    );
    for (const c of candidates) {
      const code = c.error != null ? Number(c.error) : null;
      if (code != null && Number.isFinite(code) && code !== 0) {
        const err = new Error(
          c.errorDescription ||
            c.errorSummary ||
            c.error_description ||
            c.errorMessage ||
            c.error_message ||
            c.message ||
            KNOWN_FB_ERROR_TEXTS[code] ||
            `Facebook error ${code}`
        );
        err.code = code;
        err.error = code;
        return classifiedError(err);
      }
      if (typeof c.error === "string" && c.error.trim()) {
        return classifiedError(new Error(c.error));
      }
      if (Array.isArray(c.errors) && c.errors.length) {
        const first = c.errors[0] || {};
        const err = new Error(
          first.message ||
            first.summary ||
            first.errorDescription ||
            first.errorSummary ||
            "Facebook returned an error"
        );
        if (first.code != null) err.code = first.code;
        return classifiedError(err);
      }
      if (typeof c.errorSummary === "string" && c.errorSummary) {
        return classifiedError(new Error(c.errorSummary));
      }
    }
    return null;
  }

  // "message (fbCode=N)" — the real Facebook reason, for
  // logs and combined route failures. Error text only;
  // never form values.
  function errorText(err) {
    if (!err) return "unknown error";
    const msg = err.message ? String(err.message) : String(err);
    const code = err.code != null ? err.code : err.error;
    return code != null && code !== "" ? `${msg} (fbCode=${code})` : msg;
  }

  function normalizeHttpResponse(res, url) {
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
      let path = "";
      try {
        path = url ? new URL(String(url)).pathname : "";
      } catch (_) {
        path = "";
      }
      const err = new Error(
        `HTTP ${status} from Facebook endpoint${path ? ` ${path}` : ""}`
      );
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
      return normalizeHttpResponse(res, url);
    } catch (err) {
      throw classifiedError(err);
    }
  }

  // ---------- validation helpers ----------

  function assertId(value, name) {
    if (value == null || String(value).trim() === "") {
      throw validationError(`Please pass a valid ${name}`);
    }
    return String(value);
  }

  function run(impl, callback) {
    return dual(
      Promise.resolve()
        .then(impl)
        .catch((e) => { throw classifiedError(e); }),
      callback
    );
  }

  // ---------- Lightspeed helpers (v2.9.37) ----------

  function lsReady() {
    if (!sendHelpers || typeof sendHelpers.publishLsTask !== "function") return false;
    if (typeof sendHelpers.lsAvailable === "function") {
      try {
        return sendHelpers.lsAvailable() === true;
      } catch (_) {
        return false;
      }
    }
    return true;
  }

  function isHardClass(err) {
    const cls = err && err.zkErrorClass;
    return cls === "auth" || cls === "checkpoint" || cls === "rate-limit";
  }

  function currentUserID() {
    try {
      if (session && typeof session.getCurrentUserID === "function") {
        const id = session.getCurrentUserID();
        if (id) return String(id);
      }
    } catch (_) { /* fall through */ }
    return session && session.userID ? String(session.userID) : "";
  }

  function lastThreadID() {
    try {
      if (sendHelpers && typeof sendHelpers.getLastThreadID === "function") {
        const id = sendHelpers.getLastThreadID();
        if (id) return String(id);
      }
    } catch (_) { /* fall through */ }
    return "";
  }

  // ---------- message actions ----------

  function setMessageReaction(emoji, messageID, callback, forceCustom) {
    // Flexible args: (emoji, messageID, callback, forceCustom)
    // is the GoatBot shape; (emoji, messageID, threadID,
    // callback, forceCustom) is accepted too.
    let cb = callback;
    let force = forceCustom;
    let threadID = "";
    if (callback != null && typeof callback !== "function" && typeof callback !== "boolean") {
      threadID = String(callback);
      cb = typeof forceCustom === "function" ? forceCustom : undefined;
      force = arguments[4];
    } else if (typeof callback === "boolean") {
      force = callback;
      cb = undefined;
    }
    return run(async () => {
      const mid = assertId(messageID, "messageID");
      const reaction = emoji == null ? "" : String(emoji);
      if (lsReady()) {
        try {
          await sendHelpers.publishLsTask({
            taskType: "set_message_reaction",
            versionId: "24585299697835063",
            tasks: [{
              label: "29",
              payload: JSON.stringify({
                thread_key: threadID || lastThreadID() || "0",
                timestamp_ms: Date.now(),
                message_id: mid,
                reaction,
                actor_id: currentUserID(),
                reaction_style: force ? 1 : null,
                sync_group: 1,
                send_attribution: 65537,
                dataclass_params: null,
                attachment_fbid: null
              }),
              queue_name: `reaction:${mid}`,
              failure_count: null
            }]
          });
          return;
        } catch (err) {
          if (isHardClass(err)) throw err;
          /* fall through to the Mercury form */
        }
      }
      const form = commonForm({
        message_id: mid,
        reaction,
        action_type: reaction ? "ma-type:add-reaction" : "ma-type:remove-reaction"
      });
      if (force) form.force_custom = "true";
      await postForm(`${BASE}/messaging/reaction/`, form);
    }, cb);
  }

  function unsendMessage(messageID, threadID, callback) {
    // Arity 3 on purpose: the zkEngine adapter routes the
    // threadID to engines whose unsendMessage declares it
    // (the LS label-33 task needs thread_key).
    let cb = callback;
    let tid = threadID;
    if (typeof threadID === "function") {
      cb = threadID;
      tid = undefined;
    }
    return run(async () => {
      const mid = assertId(messageID, "messageID");
      if (tid != null && String(tid) !== "" && lsReady()) {
        try {
          const ack = await sendHelpers.publishLsTask({
            taskType: "unsend_message",
            versionId: "25393437286970779",
            tasks: [{
              label: "33",
              payload: JSON.stringify({
                message_id: mid,
                thread_key: String(tid),
                sync_group: 1
              }),
              queue_name: "unsend_message",
              failure_count: null
            }]
          });
          if (ack && ack.body != null) {
            return { messageID: ack.messageID || mid, body: ack.body };
          }
          return { messageID: (ack && ack.messageID) || mid };
        } catch (err) {
          if (isHardClass(err)) throw err;
          /* fall through to the Mercury form */
        }
      }
      await postForm(
        `${BASE}/messaging/unsend_message/`,
        commonForm({ message_id: mid })
      );
      return { messageID: mid };
    }, cb);
  }

  function editMessage(text, messageID, callback) {
    // ZK v2.9.88: LS label-742 edit task (queue
    // "edit_message", payload {message_id, text}) — the wire
    // behind GoatStore/TikTok react-to-next-page in-place
    // edits. There is no Mercury form for edits, so when LS
    // is down this rejects and callers fall back to
    // send-unsend.
    return run(async () => {
      const mid = assertId(messageID, "messageID");
      const body = text == null ? "" : String(text);
      if (!lsReady()) {
        const err = new Error("editMessage requires the Lightspeed connection");
        err.zkErrorClass = "network";
        err.code = "LS_NOT_CONNECTED";
        throw err;
      }
      await sendHelpers.publishLsTask({
        taskType: "edit_message",
        versionId: "6903494529735864",
        tasks: [{
          label: "742",
          payload: JSON.stringify({
            message_id: mid,
            text: body
          }),
          queue_name: "edit_message",
          failure_count: null
        }]
      });
      return { messageID: mid };
    }, callback);
  }

  // ---------- read state ----------

  function markAsRead(threadID, read, callback) {
    let cb = callback;
    let state = read;
    if (typeof read === "function") {
      cb = read;
      state = true;
    }
    if (state == null) state = true;
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      // Native read receipt: /mark_thread publish (the nx
      // wire). Falls back to the Mercury form when MQTT is
      // down or the publish fails.
      if (sendHelpers && typeof sendHelpers.mqttPublish === "function") {
        try {
          await sendHelpers.mqttPublish("/mark_thread", {
            threadID: tid,
            mark: "read",
            state: Boolean(state)
          }, { qos: 1 });
          return;
        } catch (err) {
          if (isHardClass(err)) throw err;
          /* fall through to the Mercury form */
        }
      }
      await postForm(
        `${BASE}/ajax/mercury/change_read_status.php`,
        commonForm({
          "thread_ids[0]": tid,
          last_read_timestamp: String(Date.now())
        })
      );
    }, cb);
  }

  function markAsSeen(threadID, callback) {
    return markAsRead(threadID, callback);
  }

  function markAsDelivered(threadID, messageID, callback) {
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      const form = commonForm({
        "thread_ids[0]": tid,
        last_delivered_timestamp: String(Date.now())
      });
      if (messageID != null && String(messageID) !== "") {
        form.message_id = String(messageID);
        form["message_ids[0]"] = String(messageID);
      }
      await postForm(`${BASE}/ajax/mercury/change_read_status.php`, form);
    }, callback);
  }

  function markAsReadAll(callback) {
    return run(async () => {
      await postForm(
        `${BASE}/ajax/mercury/mark_read.php`,
        commonForm({ last_read_timestamp: String(Date.now()) })
      );
    }, callback);
  }

  // ---------- thread membership & requests ----------

  function handleMessageRequest(threadID, accept, callback) {
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      // Modern route first: Lightspeed accept task (label 66,
      // payload {thread_key, sync_group}) — the wire current
      // Messenger clients use to move a request thread into
      // the inbox. Reject rides the delete-thread task
      // (label 146, same payload), which removes the thread
      // from pending for this account. The old Mercury
      // change_folder.php form is kept only as a fallback
      // when LS is unavailable/rejected (live 2026-12-23:
      // Mercury-only approve failed [unknown] for a group
      // request thread).
      if (lsReady()) {
        try {
          await sendHelpers.publishLsTask({
            taskType: accept ? "accept_message_request" : "delete_thread",
            tasks: [{
              label: accept ? "66" : "146",
              payload: JSON.stringify({
                thread_key: tid,
                sync_group: 1
              }),
              queue_name: accept ? "accept_message_request" : "delete_thread",
              failure_count: null
            }]
          });
          return;
        } catch (err) {
          if (isHardClass(err)) throw err;
          /* fall through to the Mercury form */
        }
      }
      await postForm(
        `${BASE}/ajax/mercury/change_folder.php`,
        commonForm({
          "thread_ids[0]": tid,
          folder: accept ? "inbox" : "archived",
          source: "message_requests"
        })
      );
    }, callback);
  }

  function addUserToGroup(userID, threadID, callback) {
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      const ids = (Array.isArray(userID) ? userID : [userID]).map((id) =>
        assertId(id, "userID")
      );
      const form = commonForm({ thread_fbid: tid });
      ids.forEach((id, i) => {
        form[`participant_ids[${i}]`] = id;
      });
      // v3.3.1: non-JSON 200 (login/checkpoint HTML) is a
      // failure here too — never report a fake add.
      await postThreadSetting("addUserToGroup", [
        [`${BASE}/ajax/mercury/add_participants.php`, form]
      ]);
    }, callback);
  }

  function removeUserFromGroup(userID, threadID, callback) {
    return run(async () => {
      const uid = assertId(userID, "userID");
      const tid = assertId(threadID, "threadID");
      // v3.3.1: non-JSON 200 (login/checkpoint HTML) is a
      // failure here too — never report a fake removal.
      await postThreadSetting("removeUserFromGroup", [
        [
          `${BASE}/ajax/mercury/remove_participant.php`,
          commonForm({ thread_fbid: tid, participant_id: uid })
        ]
      ]);
    }, callback);
  }

  // v3.3.1: leave a group = remove self on the same
  // Mercury wire. Strict response handling via
  // postThreadSetting, so a checkpoint/login HTML 200 or an
  // FB error payload rejects instead of faking success.
  function leaveThread(threadID, callback) {
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      const uid = currentUserID();
      if (!uid) throw validationError("Please pass a valid userID");
      await postThreadSetting("leaveThread", [
        [
          `${BASE}/ajax/mercury/remove_participant.php`,
          commonForm({ thread_fbid: tid, participant_id: uid })
        ]
      ]);
    }, callback);
  }

  function changeAdminStatus(threadID, userID, admin, callback) {
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      const uid = assertId(userID, "userID");
      // v3.2.9: non-JSON 200 (login/checkpoint HTML) is a
      // failure here too — never report a fake admin change.
      await postThreadSetting("changeAdminStatus", [
        [
          `${BASE}/messaging/change_admin_status/`,
          commonForm({
            thread_fbid: tid,
            participant_id: uid,
            admin: admin ? "true" : "false"
          })
        ]
      ]);
    }, callback);
  }

  function findThreadId(parsed, depth) {
    if (!parsed || typeof parsed !== "object" || (depth || 0) > 6) return "";
    const direct =
      parsed.thread_fbid || parsed.thread_id || parsed.threadId || parsed.threadID;
    if (direct) return String(direct);
    for (const key of Object.keys(parsed)) {
      const found = findThreadId(parsed[key], (depth || 0) + 1);
      if (found) return found;
    }
    return "";
  }

  function createNewGroup(participantIDs, title, callback) {
    let cb = callback;
    let groupTitle = title;
    if (typeof title === "function") {
      cb = title;
      groupTitle = "";
    }
    return run(async () => {
      const ids = (Array.isArray(participantIDs) ? participantIDs : [participantIDs]).map(
        (id) => assertId(id, "participantID")
      );
      if (!ids.length) throw validationError("Please pass at least one participantID");
      const form = commonForm({});
      ids.forEach((id, i) => {
        form[`participant_ids[${i}]`] = id;
      });
      if (groupTitle) form.title = String(groupTitle);
      const parsed = await postForm(`${BASE}/messaging/create_group/`, form);
      const threadID = findThreadId(parsed, 0);
      if (!threadID) {
        const err = new Error("Create group failed: no thread id in Facebook response");
        err.zkErrorClass = "unknown";
        throw err;
      }
      return threadID;
    }, cb);
  }

  // ---------- thread appearance ----------

  function changeNickname(nickname, threadID, userID, callback) {
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      const uid = assertId(userID, "userID");
      const nick = nickname == null ? "" : String(nickname);
      // ZK v3.1.1: the primary route is the legacy Mercury
      // wire (save_thread_nickname + thread_or_other_fbid).
      // The set_thread_nickname/thread_fbid shape FCA ZK
      // shipped first is not a Facebook endpoint shape, and
      // the welcome handler swallowed the failure, so bot
      // joins never set the nickname (live 2026-12-21
      // 18:25 +06: welcome sent, no "ZK Bot💀" nickname).
      // A 200 with a non-JSON body (login/checkpoint HTML)
      // counts as failure here, not success, so the real
      // reason reaches the log. Auth/checkpoint/rate-limit
      // verdicts never fall back (no session churn).
      const postNickname = async (url, form) => {
        const parsed = await postForm(url, form);
        if (parsed == null) {
          const err = new Error(
            "Facebook returned an empty/non-JSON response for the nickname update"
          );
          err.zkErrorClass = "unknown";
          throw err;
        }
        return parsed;
      };
      let primaryErr;
      try {
        await postNickname(
          `${BASE}/messaging/save_thread_nickname/?source=thread_settings&dpr=1`,
          commonForm({
            nickname: nick,
            participant_id: uid,
            thread_or_other_fbid: tid
          })
        );
        return;
      } catch (err) {
        primaryErr = err;
        if (isHardClass(err)) throw err;
      }
      try {
        await postNickname(
          `${BASE}/messaging/set_thread_nickname/`,
          commonForm({
            thread_fbid: tid,
            participant_id: uid,
            nickname: nick
          })
        );
      } catch (fallbackErr) {
        const err = new Error(
          `changeNickname failed: ${errorText(primaryErr)}; ` +
            `fallback set_thread_nickname: ${errorText(fallbackErr)}`
        );
        err.code = primaryErr.code != null ? primaryErr.code : fallbackErr.code;
        err.error = err.code;
        err.zkErrorClass =
          primaryErr.zkErrorClass || fallbackErr.zkErrorClass || "unknown";
        err.primaryError = primaryErr;
        err.fallbackError = fallbackErr;
        throw classifiedError(err);
      }
    }, callback);
  }

  // v3.2.9: thread-settings writes use the legacy Mercury
  // wire first (same family as save_thread_nickname, the
  // proven nickname route) and fall back to the older
  // set_thread_* shape. A 200 with a non-JSON body counts as
  // failure, not success. Hard classes never fall back.
  async function postThreadSetting(label, attempts) {
    let primaryErr;
    for (const [url, form] of attempts) {
      try {
        const parsed = await postForm(url, form);
        if (parsed == null) {
          const err = new Error(
            `Facebook returned an empty/non-JSON response for ${label}`
          );
          err.zkErrorClass = "unknown";
          throw err;
        }
        return;
      } catch (err) {
        if (!primaryErr) primaryErr = err;
        if (isHardClass(err)) throw err;
      }
    }
    const err = new Error(`${label} failed: ${errorText(primaryErr)}`);
    err.code = primaryErr.code != null ? primaryErr.code : undefined;
    err.error = err.code;
    err.zkErrorClass = primaryErr.zkErrorClass || "unknown";
    err.primaryError = primaryErr;
    throw classifiedError(err);
  }

  function setTitle(title, threadID, callback) {
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      const value = title == null ? "" : String(title);
      await postThreadSetting("setTitle", [
        [
          `${BASE}/messaging/set_thread_name/?source=thread_settings&dpr=1`,
          commonForm({ thread_or_other_fbid: tid, thread_name: value })
        ],
        [
          `${BASE}/messaging/set_thread_title/`,
          commonForm({ thread_fbid: tid, title: value })
        ]
      ]);
    }, callback);
  }

  function changeThreadColor(color, threadID, callback) {
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      const value = assertId(color, "color");
      await postForm(
        `${BASE}/messaging/set_thread_color/`,
        commonForm({ thread_fbid: tid, color: value, theme_id: value })
      );
    }, callback);
  }

  function changeThreadEmoji(emoji, threadID, callback) {
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      const value = emoji == null ? "" : String(emoji);
      await postThreadSetting("changeThreadEmoji", [
        [
          `${BASE}/messaging/save_thread_emoji/?source=thread_settings&dpr=1`,
          commonForm({ thread_or_other_fbid: tid, emoji: value })
        ],
        [
          `${BASE}/messaging/set_thread_emoji/`,
          commonForm({ thread_fbid: tid, emoji: value, thread_icon: value })
        ]
      ]);
    }, callback);
  }

  function changeGroupImage(stream, threadID, callback) {
    return run(async () => {
      const tid = assertId(threadID, "threadID");
      if (stream == null) throw validationError("Please pass an image stream");
      const uploaded = await uploadAttachment(stream);
      const imageID = uploaded && (uploaded.id || uploaded.ID);
      if (!imageID) {
        const err = new Error("Group image upload failed: no image id returned");
        err.zkErrorClass = "unknown";
        throw err;
      }
      await postForm(
        `${BASE}/messaging/set_thread_image/`,
        commonForm({ thread_fbid: tid, image_id: String(imageID) })
      );
    }, callback);
  }

  function changeAvatar(stream, caption, expiration, callback) {
    let cb = callback;
    let cap = caption;
    let exp = expiration;
    if (typeof caption === "function") {
      cb = caption;
      cap = "";
      exp = null;
    } else if (typeof expiration === "function") {
      cb = expiration;
      exp = null;
    }
    return run(async () => {
      if (stream == null) throw validationError("Please pass an image stream");
      const uploaded = await uploadAttachment(stream);
      const imageID = uploaded && (uploaded.id || uploaded.ID);
      if (!imageID) {
        const err = new Error("Avatar upload failed: no image id returned");
        err.zkErrorClass = "unknown";
        throw err;
      }
      const form = commonForm({
        image_id: String(imageID),
        caption: cap == null ? "" : String(cap)
      });
      if (exp != null && String(exp) !== "") form.expiration_time = String(exp);
      await postForm(`${BASE}/profile/picture/upload/`, form);
    }, cb);
  }

  // ---------- friend requests (v3.3.0, _acp) ----------
  // Original implementation on the legacy ajax wire (same
  // family as the proven Mercury routes). List: the friend
  // requests page embeds its Relay store; requesters are the
  // user nodes carrying friending markers. Accept/reject:
  // POST /ajax/friends/requests/response/ with to_friend +
  // action confirm/delete. A non-JSON 200 (login/checkpoint
  // HTML) is a failure, never fake success; hard classes
  // (auth/checkpoint/rate-limit) never retry.

  function parseFriendRequests(html, selfID) {
    const text = String(html || "");
    if (!/friend/i.test(text)) {
      const err = new Error("Friend requests page carried no friending data");
      err.zkErrorClass = "unknown";
      throw classifiedError(err);
    }
    const found = new Map();
    const nodeRe = /"id":"(\d{5,})","name":"((?:[^"\\]|\\.)*)"/g;
    let match;
    while ((match = nodeRe.exec(text)) !== null) {
      const uid = match[1];
      if (uid === String(selfID || "") || found.has(uid)) continue;
      // Marker must sit inside this user node (after the
      // name), not in a neighbouring node.
      const around = text.slice(
        match.index,
        match.index + match[0].length + 300
      );
      if (!/friending|friend_request|friendRequest/i.test(around)) continue;
      let name = match[2];
      try { name = JSON.parse(`"${name}"`); } catch (_) { /* keep raw */ }
      found.set(uid, { userID: uid, name: name || "Facebook user" });
    }
    return [...found.values()];
  }

  function getFriendRequests(callback) {
    return run(async () => {
      if (!http || typeof http.get !== "function") {
        const err = new Error("HTTP layer unavailable (get missing)");
        err.zkErrorClass = "network";
        throw err;
      }
      const res = await http.get(`${BASE}/friends/requests/`);
      const status =
        res && typeof res.status === "number" ? res.status : null;
      if (status != null && status >= 400) {
        const err = new Error(`HTTP ${status} from Facebook friend requests page`);
        err.statusCode = status;
        throw classifiedError(err);
      }
      const html =
        res && typeof res.text === "string"
          ? res.text
          : res && typeof res.body === "string"
            ? res.body
            : "";
      if (/checkpoint|login/i.test(String(res && res.finalUrl || ""))) {
        const err = new Error("Friend requests page redirected to login/checkpoint");
        err.zkErrorClass = "checkpoint";
        throw classifiedError(err);
      }
      return parseFriendRequests(html, currentUserID());
    }, callback);
  }

  function handleFriendRequest(userID, accept, callback) {
    return run(async () => {
      const uid = assertId(userID, "userID");
      await postThreadSetting("handleFriendRequest", [
        [
          `${BASE}/ajax/friends/requests/response/`,
          commonForm({
            to_friend: uid,
            action: accept ? "confirm" : "delete",
            how_found: "friend_requests"
          })
        ]
      ]);
    }, callback);
  }

  return {
    getFriendRequests,
    handleFriendRequest,
    setMessageReaction,
    unsendMessage,
    editMessage,
    markAsRead,
    markAsDelivered,
    markAsSeen,
    markAsReadAll,
    handleMessageRequest,
    addUserToGroup,
    removeUserFromGroup,
    leaveThread,
    changeNickname,
    setTitle,
    changeThreadColor,
    changeThreadEmoji,
    changeGroupImage,
    changeAvatar,
    changeAdminStatus,
    createNewGroup
  };
}

module.exports = {
  createActions
};
