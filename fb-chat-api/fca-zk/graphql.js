"use strict";

/**
 * FCA ZK engine — GraphQL transport (original ZK code, Part A)
 *
 * POSTs persisted GraphQL documents to Facebook's web GraphQL
 * endpoint with the session's common form fields, unwraps the
 * response, extracts GraphQL errors recursively, and classifies
 * failures through zkErrors. Also owns getSeqID, the Lightspeed
 * sequence probe the listener and thread list are built on.
 *
 * SECURITY: error messages are redacted and truncated; raw response
 * bodies and token values never appear in thrown errors.
 */

const { createHttpClient, buildCommonForm, parseFacebookJson } = require("./http");

let zkErrors = null;
try {
	zkErrors = require("../src/zkErrors");
} catch (_) {
	zkErrors = null;
}
let zkForensics = null;
try {
	zkForensics = require("../src/zkForensics");
} catch (_) {
	zkForensics = null;
}

const GRAPHQL_URL = "https://www.facebook.com/api/graphql/";
// ZK v2.7.2: the Lightspeed seq doc is served by the BATCH endpoint
// with a `queries` batch param (o0.query_params) — the same shape
// the proven legacy probe uses. POSTing doc_id+variables to
// /api/graphql/ (Relay style) does not return a sync_sequence_id,
// which made every ZK listen generation die as "network".
const GRAPHQLBATCH_URL = "https://www.facebook.com/api/graphqlbatch/";
const SEQ_DOC_ID = "3336396659757871";
const SEQ_FRIENDLY_NAME = "LSPlatformGraphQLLightspeedRequestQuery";
const SEQ_KEYS = [
	"sync_sequence_id", "syncSequenceId", "seq_id", "seqId",
	"sequence_id", "iris_seq_id", "initial_titan_sequence_id"
];

function redact(value) {
	let text = String(value == null ? "" : value);
	if (zkErrors && typeof zkErrors.redactSecrets === "function") text = zkErrors.redactSecrets(text);
	return text.replace(/https?:\/\/\S+/gi, "[url]").replace(/\s+/g, " ").trim().slice(0, 200);
}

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

function makeError(message, zkErrorClass, details = {}) {
	const err = new Error(redact(message));
	err.name = zkErrorClass === "checkpoint" ? "CHECKPOINT" : zkErrorClass === "auth" ? "NOT_LOGGED_IN" : "ZkGraphqlError";
	err.error = err.message;
	err.zkErrorClass = zkErrorClass || "unknown";
	err.zkSessionDead = err.zkErrorClass === "auth" || err.zkErrorClass === "checkpoint";
	err.code = details.code != null ? details.code : null;
	err.statusCode = details.statusCode != null ? details.statusCode : null;
	err.status = err.statusCode;
	if (details.fbErrors) err.fbErrors = details.fbErrors;
	// Sanitized failure forensics (step / HTTP status / FB code /
	// response-shape flags) so callers can log WHY a probe failed
	// instead of collapsing everything to class=network.
	if (details.zkDiag) err.zkDiag = details.zkDiag;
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
			/* diagnostics must never break the engine */
		}
	};
}

/** Response-shape flags for diagnostics — booleans/keys only. */
function shapeFlags(parsed) {
	if (Array.isArray(parsed)) {
		const first = parsed[0] && typeof parsed[0] === "object" ? parsed[0] : {};
		const o0 = first.o0 && typeof first.o0 === "object" ? first.o0 : null;
		const data = o0 && o0.data && typeof o0.data === "object" ? o0.data : null;
		const threads = data && data.viewer && data.viewer.message_threads;
		return `array[${parsed.length}] o0=${o0 ? "yes" : "no"} data=${data ? "yes" : "no"} threads=${threads ? "yes" : "no"} seq=${threads && threads.sync_sequence_id != null ? "yes" : "no"}`;
	}
	if (parsed && typeof parsed === "object") {
		const keys = Object.keys(parsed).slice(0, 8).join(",");
		return `object keys=${keys || "none"}`;
	}
	return "none";
}

/**
 * Parse a graphqlbatch body: Facebook returns several JSON objects
 * back to back (separated by \r\n), optionally behind for(;;);.
 */
function parseBatchResponse(text) {
	let body = String(text == null ? "" : text).trim();
	for (;;) {
		const stripped = body.replace(/^\s*for\s*\(\s*;\s*;\s*\)\s*;\s*/, "");
		if (stripped === body) break;
		body = stripped;
	}
	if (!body) return null;
	try {
		return JSON.parse(body);
	} catch (_) {
		/* concatenated objects below */
	}
	const joined = body.split(/\}\r?\n *\{/);
	if (joined.length > 1) {
		try {
			return JSON.parse(`[${joined.join("},{")}]`);
		} catch (_) {
			/* fall through to line mode */
		}
	}
	const lines = body.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
	const out = [];
	for (const line of lines) {
		try {
			out.push(JSON.parse(line.replace(/^for\(;;\);/, "")));
		} catch (_) {
			out.length = 0;
			break;
		}
	}
	if (out.length) return out.length === 1 ? out[0] : out;
	throw new Error("batch parse failed");
}

/** The proven Lightspeed seq batch form (av + queries/o0). */
function buildSeqBatchForm(session, { limit, tags, before } = {}) {
	const userID = (session && typeof session.getCurrentUserID === "function"
		? session.getCurrentUserID()
		: session && session.userID) || "";
	const pageID = session && session.options && session.options.pageID;
	return buildCommonForm(session, {
		av: pageID || (session && session.iUserID) || userID || "",
		queries: JSON.stringify({
			o0: {
				doc_id: SEQ_DOC_ID,
				query_params: {
					limit: limit != null ? limit : 1,
					before: before != null ? before : null,
					tags: tags || ["INBOX", "PENDING", "OTHER"],
					includeDeliveryReceipts: false,
					includeSeqID: true
				}
			}
		})
	});
}

/**
 * Depth-first search for the first value stored under any of `keys`
 * (checked in the given order at each node). Cycle-safe.
 */
function findFirstValue(root, keys) {
	const keyList = Array.isArray(keys) ? keys : [keys];
	const seen = new WeakSet();
	function walk(node) {
		if (node == null || typeof node !== "object") return undefined;
		if (seen.has(node)) return undefined;
		seen.add(node);
		if (!Array.isArray(node)) {
			for (const key of keyList) {
				if (Object.prototype.hasOwnProperty.call(node, key) && node[key] != null && node[key] !== "") {
					return node[key];
				}
			}
		}
		const children = Array.isArray(node) ? node : Object.values(node);
		for (const child of children) {
			const found = walk(child);
			if (found !== undefined) return found;
		}
		return undefined;
	}
	return walk(root);
}

function findAllValues(root, keys, limit) {
	const keyList = Array.isArray(keys) ? keys : [keys];
	const out = [];
	const seen = new WeakSet();
	(function walk(node) {
		if (node == null || typeof node !== "object" || out.length >= (limit || 100)) return;
		if (seen.has(node)) return;
		seen.add(node);
		if (!Array.isArray(node)) {
			for (const key of keyList) {
				if (Object.prototype.hasOwnProperty.call(node, key) && node[key] != null) out.push(node[key]);
			}
		}
		const children = Array.isArray(node) ? node : Object.values(node);
		for (const child of children) walk(child);
	})(root);
	return out;
}

function numericCodeOf(errorObj) {
	if (!errorObj || typeof errorObj !== "object") return null;
	const candidates = [
		errorObj.code,
		errorObj.error_code,
		errorObj.errorCode,
		errorObj.extensions && errorObj.extensions.code,
		errorObj.extensions && errorObj.extensions.error_code
	];
	for (const c of candidates) {
		if (typeof c === "number" && Number.isFinite(c)) return c;
		if (typeof c === "string" && /^\d+$/.test(c.trim())) return Number(c.trim());
	}
	return null;
}

/** Recursively collect GraphQL error entries from a parsed payload. */
function extractErrors(parsed) {
	const errors = [];
	const seen = new WeakSet();
	(function walk(node, depth) {
		if (node == null || depth > 8 || errors.length >= 10) return;
		if (Array.isArray(node)) {
			for (const item of node) walk(item, depth + 1);
			return;
		}
		if (typeof node !== "object") return;
		if (seen.has(node)) return;
		seen.add(node);
		if (Array.isArray(node.errors)) {
			for (const e of node.errors) {
				if (e && typeof e === "object") {
					errors.push({
						message: redact(e.message || e.summary || e.error_summary || e.description || "GraphQL error"),
						code: numericCodeOf(e),
						summary: e.summary ? redact(e.summary) : null
					});
				} else if (e) {
					errors.push({ message: redact(e), code: null, summary: null });
				}
			}
		}
		// legacy payload style: {error: 1357004, errorSummary: "..."}
		const legacyCode = typeof node.error === "number" ? node.error
			: (typeof node.error === "string" && /^\d+$/.test(node.error) ? Number(node.error) : null);
		if (legacyCode != null && legacyCode !== 0) {
			errors.push({
				message: redact(node.errorSummary || node.error_summary || node.errorDescription || node.error_description || `Facebook error ${legacyCode}`),
				code: legacyCode,
				summary: null
			});
		} else if (node.error && typeof node.error === "object" && (node.error.message || node.error.code)) {
			errors.push({
				message: redact(node.error.message || "GraphQL error"),
				code: numericCodeOf(node.error),
				summary: null
			});
		}
		if (node.error_summary && !errors.length) {
			errors.push({ message: redact(node.error_summary), code: numericCodeOf(node), summary: null });
		}
		for (const value of Object.values(node)) walk(value, depth + 1);
	})(parsed, 0);
	return errors;
}

function errorFromGraphqlErrors(errors, statusCode) {
	const first = errors[0] || {};
	const classified = classify({
		error: first.code != null ? first.code : first.message,
		message: errors.map((e) => e.message).join(" "),
		code: first.code,
		statusCode
	});
	// keep the specific (redacted) FB message for non-session classes;
	// session classes get the canonical zkErrors wording
	const message = (classified.class === "auth" || classified.class === "checkpoint" || classified.class === "rate-limit")
		? classified.message
		: (first.message || classified.message);
	return makeError(message, classified.class, {
		code: first.code != null ? first.code : classified.code,
		statusCode: statusCode != null ? statusCode : classified.statusCode,
		fbErrors: errors
	});
}

function htmlFailureClass(text, status) {
	let checkpoint = false;
	let loginForm = false;
	if (zkForensics && typeof zkForensics.collectPageMarkers === "function") {
		try {
			const markers = zkForensics.collectPageMarkers(text);
			checkpoint = Boolean(markers.checkpoint || markers.confirmIdentity);
			loginForm = Boolean(markers.loginForm);
		} catch (_) {
			/* fall through */
		}
	}
	if (!checkpoint && !loginForm) {
		const lower = String(text || "").toLowerCase();
		checkpoint = /checkpoint|confirm your identity|verify your identity|suspicious|security check/.test(lower);
		loginForm = /login_form|name=["']pass["']/.test(lower);
	}
	if (checkpoint) return "checkpoint";
	if (loginForm || status === 401) return "auth";
	if (status === 429) return "rate-limit";
	if (status >= 500) return "network";
	return null;
}

/**
 * Sanitized forensics for a non-JSON GraphQL body (ZK v2.7.3): the
 * v2.7.2 live failure was "HTTP 200, non-JSON, shape=none" with no
 * way to tell a login page from a checkpoint from a consent wall.
 * Only structural signals leave this function — content-type, body
 * length, sanitized <title>, marker flags — never body content.
 */
function bodyForensics(text, res) {
	const body = String(text == null ? "" : text);
	let contentType = "";
	try {
		const raw = res && res.headers && typeof res.headers.get === "function"
			? res.headers.get("content-type")
			: null;
		if (raw) contentType = redact(String(raw).split(";")[0]).slice(0, 40);
	} catch (_) {
		/* diagnostics only */
	}
	let markers = null;
	if (zkForensics && typeof zkForensics.collectPageMarkers === "function") {
		try {
			markers = zkForensics.collectPageMarkers(body);
		} catch (_) {
			markers = null;
		}
	}
	const lower = body.toLowerCase();
	const loginForm = markers ? Boolean(markers.loginForm) : /login_form|name=["']pass["']/.test(lower);
	const checkpoint = markers
		? Boolean(markers.checkpoint || markers.confirmIdentity)
		: /checkpoint|confirm your identity|verify your identity|suspicious|security check/.test(lower);
	const dtsgPresent = markers
		? Boolean(markers.dtsgFound)
		: /DTSGInitData|DTSGInitialData|name=["']fb_dtsg["']|"fb_dtsg"\s*:/.test(body);
	let title = "";
	if (zkForensics && typeof zkForensics.extractTitle === "function") {
		try {
			title = zkForensics.extractTitle(body);
		} catch (_) {
			title = "";
		}
	}
	if (!title) {
		const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(body);
		if (m) title = redact(m[1].replace(/<[^>]*>/g, " ")).slice(0, 80);
	}
	return {
		contentType: contentType || "none",
		bodyLength: body.length,
		title,
		loginForm,
		checkpoint,
		dtsgPresent
	};
}

function forensicsSuffix(f) {
	if (!f) return "";
	return ` ct=${f.contentType} len=${f.bodyLength} loginForm=${f.loginForm ? "yes" : "no"} ` +
		`checkpoint=${f.checkpoint ? "yes" : "no"} dtsgPresent=${f.dtsgPresent ? "yes" : "no"} title="${f.title}"`;
}

function createGraphql(session, http, deps = {}) {
	const client = http || (session && session.http) || createHttpClient(session, deps);
	const graphqlUrl = deps.graphqlUrl || GRAPHQL_URL;
	const batchUrl = deps.graphqlBatchUrl || GRAPHQLBATCH_URL;
	const diag = makeDiagLogger(deps);
	const dtsgFound = () => Boolean(session && session.fbDtsg);

	function diagFor(step, statusCode, fbCode, parsed, forensics) {
		const d = {
			step,
			httpStatus: statusCode != null ? statusCode : 0,
			fbCode: fbCode != null ? fbCode : null,
			shape: shapeFlags(parsed),
			dtsgFound: dtsgFound()
		};
		if (forensics) d.forensics = forensics;
		return d;
	}

	function logDiag(step, err, parsed, ok) {
		const d = (err && err.zkDiag) || diagFor(step, err && err.statusCode, err && err.code, parsed);
		diag(
			`getSeqID step=${step} ok=${ok ? "yes" : "no"} httpStatus=${d.httpStatus} ` +
			`fbCode=${d.fbCode == null ? "none" : d.fbCode} class=${(err && err.zkErrorClass) || (ok ? "ok" : "unknown")} ` +
			`dtsgFound=${d.dtsgFound ? "yes" : "no"} shape=${d.shape}${forensicsSuffix(d.forensics)}`
		);
	}

	/**
	 * ZK v2.7.3: never POST GraphQL without an fb_dtsg. When the
	 * session holds none (login hunt missed, token expired), run one
	 * multi-surface refresh first; auth/checkpoint verdicts from the
	 * refresh are authoritative and throw.
	 */
	async function ensureDtsg() {
		if (!session || session.fbDtsg) return;
		try {
			const { refreshFbDtsg } = require("./login");
			await refreshFbDtsg(session, client, deps);
		} catch (err) {
			if (err && (err.zkErrorClass === "auth" || err.zkErrorClass === "checkpoint")) throw err;
			diag(`dtsg refresh before GraphQL failed class=${(err && err.zkErrorClass) || "unknown"} — proceeding, response forensics will classify`);
		}
	}

	async function postGraphqlOnce({ docId, variables, friendlyName, form, query }) {
		const fields = buildCommonForm(session, {
			...(form || {}),
			variables: typeof variables === "string" ? variables : JSON.stringify(variables || {}),
			fb_api_req_friendly_name: friendlyName || "",
			fb_api_caller_class: "RelayModern",
			server_timestamps: "true"
		});
		// An empty lsd= field is worse than none (Facebook treats a
		// present-but-blank token as a mismatch on some surfaces).
		if (session && session.lsd) fields.lsd = session.lsd;
		if (docId != null && docId !== "") fields.doc_id = String(docId);
		if (query) fields.query = query;
		let res;
		try {
			res = await client.postForm(graphqlUrl, fields, {
				headers: friendlyName ? { "X-FB-Friendly-Name": friendlyName } : {}
			});
		} catch (err) {
			if (err && err.zkErrorClass) throw err;
			const classified = classify(err);
			throw makeError(classified.message, classified.class, {
				code: classified.code,
				statusCode: classified.statusCode
			});
		}
		let parsed;
		try {
			parsed = typeof res.json === "function" ? res.json() : parseFacebookJson(res.text);
		} catch (_) {
			const forensics = bodyForensics(res.text, res);
			const zkDiag = diagFor("graphql", res.status, null, null, forensics);
			const failureClass = htmlFailureClass(res.text, res.status);
			if (failureClass === "checkpoint") throw makeError("Facebook checkpoint / identity verification required", "checkpoint", { statusCode: res.status, zkDiag });
			if (failureClass === "auth") throw makeError("Session not accepted (logged out or cookie expired)", "auth", { statusCode: res.status, zkDiag });
			if (failureClass === "rate-limit") throw makeError("Facebook rate limit / temporary block — backing off", "rate-limit", { statusCode: res.status, zkDiag });
			if (failureClass === "network") throw makeError(`GraphQL server error (HTTP ${res.status})`, "network", { statusCode: res.status, zkDiag });
			throw makeError(`GraphQL returned a non-JSON response (HTTP ${res.status})`, "unknown", { statusCode: res.status, zkDiag });
		}
		const errors = extractErrors(parsed);
		if (errors.length) throw errorFromGraphqlErrors(errors, res.status);
		if (res.status >= 400) {
			const failureClass = htmlFailureClass(res.text, res.status) || (res.status === 401 ? "auth" : res.status >= 500 ? "network" : "unknown");
			const classified = classify({ statusCode: res.status });
			throw makeError(
				failureClass === "unknown" ? `GraphQL request failed (HTTP ${res.status})` : classified.message,
				failureClass,
				{ statusCode: res.status }
			);
		}
		return parsed;
	}

	/**
	 * POST a persisted GraphQL document. One transparent retry after
	 * an fb_dtsg refresh when Facebook reports a token mismatch.
	 */
	async function postGraphql(opts = {}) {
		const docId = opts.docId != null ? opts.docId : opts.doc_id;
		try {
			return await postGraphqlOnce({ ...opts, docId });
		} catch (err) {
			const text = `${(err && err.message) || ""} ${err && err.fbErrors ? err.fbErrors.map((e) => e.message).join(" ") : ""}`;
			const dtsgStale = /dtsg|csrf|token mismatch|invalid.*token/i.test(text)
				&& err.zkErrorClass !== "checkpoint";
			if (!dtsgStale || !session) throw err;
			try {
				const { refreshFbDtsg } = require("./login");
				await refreshFbDtsg(session, client);
			} catch (_) {
				throw err; // surface the original GraphQL failure
			}
			return postGraphqlOnce({ ...opts, docId });
		}
	}

	/**
	 * Primary seq path: POST /api/graphqlbatch/ with the `queries`
	 * batch form. Returns { seqId, raw } or throws a classified
	 * error carrying zkDiag forensics.
	 */
	async function postSeqBatch({ limit, tags, before }) {
		const step = "batch";
		let res;
		try {
			res = await client.postForm(batchUrl, buildSeqBatchForm(session, { limit, tags, before }), {
				headers: { "X-FB-Friendly-Name": SEQ_FRIENDLY_NAME }
			});
		} catch (err) {
			if (err && err.zkErrorClass) {
				if (!err.zkDiag) err.zkDiag = diagFor(step, err.statusCode, err.code, null);
				throw err;
			}
			const classified = classify(err);
			throw makeError(classified.message, classified.class, {
				code: classified.code,
				statusCode: classified.statusCode,
				zkDiag: diagFor(step, classified.statusCode, classified.code, null)
			});
		}
		let parsed;
		try {
			parsed = parseBatchResponse(res.text);
		} catch (_) {
			const failureClass = htmlFailureClass(res.text, res.status);
			const zkDiag = diagFor(step, res.status, null, null, bodyForensics(res.text, res));
			if (failureClass === "checkpoint") throw makeError("Facebook checkpoint / identity verification required", "checkpoint", { statusCode: res.status, zkDiag });
			if (failureClass === "auth") throw makeError("Session not accepted (logged out or cookie expired)", "auth", { statusCode: res.status, zkDiag });
			if (failureClass === "rate-limit") throw makeError("Facebook rate limit / temporary block — backing off", "rate-limit", { statusCode: res.status, zkDiag });
			if (failureClass === "network") throw makeError(`GraphQL server error (HTTP ${res.status})`, "network", { statusCode: res.status, zkDiag });
			throw makeError(`GraphQL batch returned a non-JSON response (HTTP ${res.status})`, "unknown", { statusCode: res.status, zkDiag });
		}
		const errors = extractErrors(parsed);
		if (errors.length) {
			const err = errorFromGraphqlErrors(errors, res.status);
			err.zkDiag = diagFor(step, res.status, err.code, parsed);
			throw err;
		}
		if (Array.isArray(parsed)) {
			const tail = parsed[parsed.length - 1] || {};
			if (tail.error_results > 0) {
				const err = makeError("GraphQL batch reported error_results", "unknown", {
					statusCode: res.status,
					zkDiag: diagFor(step, res.status, null, parsed)
				});
				throw err;
			}
			if (tail.successful_results === 0) {
				throw makeError("GraphQL batch had no successful results", "unknown", {
					statusCode: res.status,
					zkDiag: diagFor(step, res.status, null, parsed)
				});
			}
		}
		if (res.status >= 400) {
			const failureClass = htmlFailureClass(res.text, res.status) || (res.status === 401 ? "auth" : res.status >= 500 ? "network" : "unknown");
			const classified = classify({ statusCode: res.status });
			throw makeError(
				failureClass === "unknown" ? `GraphQL batch request failed (HTTP ${res.status})` : classified.message,
				failureClass,
				{ statusCode: res.status, zkDiag: diagFor(step, res.status, classified.code, parsed) }
			);
		}
		const seq = findFirstValue(parsed, SEQ_KEYS);
		return { seqId: seq == null ? null : String(seq), raw: parsed, status: res.status };
	}

	async function getSeqIDWithRaw(opts = {}) {
		// tolerate getSeqID(session) callers from sibling ZK modules
		const sessionLike = opts && typeof opts === "object" && (opts.jar || opts.userID != null && opts.options);
		const args = typeof opts === "number" ? { limit: opts } : (sessionLike ? {} : (opts || {}));
		const limit = args.limit != null ? args.limit : 1;
		const tags = args.tags || ["INBOX", "PENDING", "OTHER"];
		const before = args.before != null ? args.before : null;

		await ensureDtsg();

		let batchError = null;
		try {
			const { seqId, raw, status } = await postSeqBatch({ limit, tags, before });
			if (seqId) {
				if (session) session.irisSeqId = seqId;
				logDiag("batch", null, raw, true);
				return { seqId, raw, data: raw };
			}
			batchError = makeError("Sequence ID not found in GraphQL batch response", "unknown", {
				code: "SEQ_NOT_FOUND",
				statusCode: status,
				zkDiag: diagFor("batch", status, null, raw)
			});
		} catch (err) {
			batchError = err;
			logDiag("batch", err, null, false);
			// Session-dead / rate-limit verdicts are authoritative —
			// a second endpoint cannot overturn them.
			if (err && (err.zkErrorClass === "auth" || err.zkErrorClass === "checkpoint" || err.zkErrorClass === "rate-limit")) throw err;
		}

		// Fallback: single-document /api/graphql/ (kept for the day
		// Facebook moves the seq doc off the batch surface).
		try {
			const parsed = await postGraphql({
				docId: SEQ_DOC_ID,
				friendlyName: SEQ_FRIENDLY_NAME,
				variables: {
					limit,
					tags,
					before,
					includeDeliveryReceipts: false,
					includeSeqID: true
				}
			});
			const seq = findFirstValue(parsed, SEQ_KEYS);
			const seqId = seq == null ? null : String(seq);
			if (seqId) {
				if (session) session.irisSeqId = seqId;
				logDiag("graphql-fallback", null, parsed, true);
				return { seqId, raw: parsed, data: parsed };
			}
			const err = makeError("Sequence ID not found in GraphQL response", "unknown", {
				code: "SEQ_NOT_FOUND",
				zkDiag: diagFor("graphql-fallback", 200, null, parsed)
			});
			logDiag("graphql-fallback", err, parsed, false);
			throw batchError || err;
		} catch (err) {
			if (err && (err.zkErrorClass === "auth" || err.zkErrorClass === "checkpoint")) {
				if (!err.zkDiag) err.zkDiag = diagFor("graphql-fallback", err.statusCode, err.code, null);
				logDiag("graphql-fallback", err, null, false);
				throw err;
			}
			logDiag("graphql-fallback", err, null, false);
			// Surface the batch error: it came from the proven path
			// and carries the richest forensics.
			throw batchError || err;
		}
	}

	async function getSeqID(opts = {}) {
		const { seqId } = await getSeqIDWithRaw(opts);
		if (seqId == null) {
			throw makeError("Sequence ID not found in GraphQL response", "unknown", { code: "SEQ_NOT_FOUND" });
		}
		return seqId;
	}

	/**
	 * ZK v2.9.37: generic graphqlbatch POST (av + queries form),
	 * the same surface the seq doc rides. Used by thread-history
	 * fetches. Returns the parsed batch (array of result objects
	 * with the o0 entry first, or a single object). Error
	 * discipline mirrors postSeqBatch: GraphQL errors, batch
	 * error_results and HTTP failures throw classified errors.
	 */
	async function postBatch(queries, { friendlyName } = {}) {
		const step = "batch-generic";
		await ensureDtsg();
		const userID = (session && typeof session.getCurrentUserID === "function"
			? session.getCurrentUserID()
			: session && session.userID) || "";
		const pageID = session && session.options && session.options.pageID;
		const form = buildCommonForm(session, {
			av: pageID || (session && session.iUserID) || userID || "",
			queries: JSON.stringify(queries || {})
		});
		let res;
		try {
			res = await client.postForm(batchUrl, form, {
				headers: friendlyName ? { "X-FB-Friendly-Name": friendlyName } : {}
			});
		} catch (err) {
			if (err && err.zkErrorClass) throw err;
			const classified = classify(err);
			throw makeError(classified.message, classified.class, {
				code: classified.code,
				statusCode: classified.statusCode,
				zkDiag: diagFor(step, classified.statusCode, classified.code, null)
			});
		}
		let parsed;
		try {
			parsed = parseBatchResponse(res.text);
		} catch (_) {
			const failureClass = htmlFailureClass(res.text, res.status);
			const zkDiag = diagFor(step, res.status, null, null, bodyForensics(res.text, res));
			if (failureClass === "checkpoint") throw makeError("Facebook checkpoint / identity verification required", "checkpoint", { statusCode: res.status, zkDiag });
			if (failureClass === "auth") throw makeError("Session not accepted (logged out or cookie expired)", "auth", { statusCode: res.status, zkDiag });
			if (failureClass === "rate-limit") throw makeError("Facebook rate limit / temporary block — backing off", "rate-limit", { statusCode: res.status, zkDiag });
			if (failureClass === "network") throw makeError(`GraphQL server error (HTTP ${res.status})`, "network", { statusCode: res.status, zkDiag });
			throw makeError(`GraphQL batch returned a non-JSON response (HTTP ${res.status})`, "unknown", { statusCode: res.status, zkDiag });
		}
		const errors = extractErrors(parsed);
		if (errors.length) {
			const err = errorFromGraphqlErrors(errors, res.status);
			err.zkDiag = diagFor(step, res.status, err.code, parsed);
			throw err;
		}
		if (Array.isArray(parsed)) {
			const tail = parsed[parsed.length - 1] || {};
			if (tail.error_results > 0) {
				throw makeError("GraphQL batch reported error_results", "unknown", {
					statusCode: res.status,
					zkDiag: diagFor(step, res.status, null, parsed)
				});
			}
		}
		if (res.status >= 400) {
			const failureClass = htmlFailureClass(res.text, res.status) || (res.status === 401 ? "auth" : res.status >= 500 ? "network" : "unknown");
			const classified = classify({ statusCode: res.status });
			throw makeError(
				failureClass === "unknown" ? `GraphQL batch request failed (HTTP ${res.status})` : classified.message,
				failureClass,
				{ statusCode: res.status, zkDiag: diagFor(step, res.status, classified.code, parsed) }
			);
		}
		return parsed;
	}

	return { postGraphql, postBatch, getSeqID, getSeqIDWithRaw, session, http: client };
}

module.exports = {
	createGraphql,
	findFirstValue,
	findAllValues,
	extractErrors,
	buildSeqBatchForm,
	parseBatchResponse,
	shapeFlags,
	bodyForensics,
	htmlFailureClass,
	GRAPHQL_URL,
	GRAPHQLBATCH_URL,
	SEQ_DOC_ID,
	SEQ_KEYS
};
