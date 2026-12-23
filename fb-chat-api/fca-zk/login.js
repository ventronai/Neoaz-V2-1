"use strict";

/**
 * FCA ZK engine — cookie login & page-token extraction (original ZK
 * code, Part A)
 *
 * Logs a ZK session in with an appState (cookie) credential set:
 * validates the required cookies, fetches the Facebook homepage,
 * classifies the outcome (ok / auth / checkpoint / network), and
 * extracts the page tokens the engine needs (fb_dtsg, lsd, spin,
 * MQTT config).
 *
 * SECURITY: token/cookie VALUES are stored on the session only —
 * never logged. Diagnostics go through zkForensics' safe one-liners
 * when a logger is supplied.
 */

const { createSession } = require("./session");
const { createHttpClient, HttpError } = require("./http");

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

const HOMEPAGE_URL = "https://www.facebook.com/";
const MESSAGES_URL = "https://www.facebook.com/messages/";
const ME_URL = "https://www.facebook.com/me";
const MOBILE_URL = "https://m.facebook.com/";
const AJAX_DTSG_URL = "https://www.facebook.com/ajax/dtsg/?__a=1";
// ZK v2.7.3: token surfaces are always fetched with a DESKTOP UA.
// The bot config UA is an Android Chrome string; Facebook serves a
// different (token-poor) page shape to mobile UAs on www, which is
// how the v2.7.2 live run ended with dtsgFound=no on a valid session.
const DESKTOP_UA =
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
// ZK v2.8.4: the mobile surface gets a mobile UA — a desktop UA on
// m.facebook.com is a shape no real browser sends.
const MOBILE_UA =
	"Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36";

function unescapeFbValue(value) {
	if (value == null) return null;
	let out = String(value)
		.replace(/&amp;/gi, "&")
		.replace(/&quot;/gi, '"')
		.replace(/&#0?39;|&apos;/gi, "'")
		.replace(/\\\//g, "/")
		.replace(/\\u0026/gi, "&");
	out = out.replace(/\\u([0-9a-fA-F]{4})/g, (m, hex) => {
		try {
			return String.fromCharCode(parseInt(hex, 16));
		} catch (_) {
			return m;
		}
	});
	return out;
}

function firstMatch(html, patterns) {
	for (const pattern of patterns) {
		const m = pattern.exec(html);
		if (m && m[1]) return unescapeFbValue(m[1]);
	}
	return null;
}

/**
 * Named fb_dtsg patterns (ZK v2.7.3). The name is logged (never the
 * value) so a live run can say WHICH markup shape carried the token
 * — or that none did. Anchored `["DTSGInitData",[],{...}]` forms
 * come first: they are the exact shape Facebook ships in homepage
 * script data and the shape the proven legacy extractor matches.
 */
const DTSG_PATTERNS = [
	["dtsg-init-anchored", /\["DTSGInitData",\[\],\{"token":"([^"]+)"/],
	["dtsg-initial-anchored", /\["DTSGInitialData",\[\],\{"token":"([^"]+)"/],
	["dtsg-init-window", /DTSGInitData[\s\S]{0,2000}?"token"\s*:\s*"([^"]+)"/],
	["dtsg-initial-window", /DTSGInitialData[\s\S]{0,2000}?"token"\s*:\s*"([^"]+)"/],
	["dtsg-init-escaped", /DTSGInitData[\s\S]{0,2000}?\\"token\\"\s*:\s*\\"([^"\\]+)\\"/],
	["dtsg-object", /"dtsg"\s*:\s*\{[^}]*?"token"\s*:\s*"([^"]+)"/],
	["input-name-first", /<input[^>]*name=["']fb_dtsg["'][^>]*value=["']([^"']+)["']/i],
	["input-value-first", /<input[^>]*value=["']([^"']+)["'][^>]*name=["']fb_dtsg["']/i],
	["fb_dtsg-json", /"fb_dtsg"\s*:\s*"([^"]+)"/],
	["fbDtsg-json", /"fbDtsg"\s*:\s*"([^"]+)"/],
	["fb_dtsg-assign", /fb_dtsg["']?\s*[:=]\s*["']([A-Za-z0-9_\-:.]+)["']/]
];

function extractFbDtsgWithPattern(html) {
	const body = String(html || "");
	for (const [name, pattern] of DTSG_PATTERNS) {
		const m = pattern.exec(body);
		if (m && m[1]) return { token: unescapeFbValue(m[1]), pattern: name };
	}
	return { token: null, pattern: null };
}

function extractFbDtsg(html) {
	return extractFbDtsgWithPattern(html).token;
}

function extractLsd(html) {
	const body = String(html || "");
	return firstMatch(body, [
		/"LSD"[\s\S]{0,300}?"token"\s*:\s*"([^"]+)"/,
		/LSDInitialData[\s\S]{0,300}?"token"\s*:\s*"([^"]+)"/,
		/<input[^>]*name=["']lsd["'][^>]*value=["']([^"']+)["']/i,
		/<input[^>]*value=["']([^"']+)["'][^>]*name=["']lsd["']/i,
		/"lsd"\s*:\s*"([^"]+)"/,
		/"__lsd"\s*:\s*"([^"]+)"/
	]);
}

function extractSpin(html) {
	const body = String(html || "");
	const spinR = firstMatch(body, [
		/"__spin_r"\s*:\s*"?(\d+)"?/,
		/__spin_r["']?\s*[:=]\s*["']?(\d+)/,
		/"__rev"\s*:\s*"?(\d+)"?/,
		/"spin_r"\s*:\s*"?(\d+)"?/,
		// ZK v2.7.2: SiteData revision (the legacy makeDefaults
		// source for __rev) — without it GraphQL forms went out
		// with an empty revision.
		/"revision"\s*:\s*"?(\d+)"?/,
		/revision["']?\s*[:=]\s*["']?(\d{6,})/,
		/"rev"\s*:\s*"?(\d{6,})"?/
	]);
	const spinT = firstMatch(body, [
		/"__spin_t"\s*:\s*"?(\d+)"?/,
		/__spin_t["']?\s*[:=]\s*["']?(\d+)/,
		/"spin_t"\s*:\s*"?(\d+)"?/
	]);
	const spinB = firstMatch(body, [
		/"__spin_b"\s*:\s*"([^"]+)"/,
		/"spin_b"\s*:\s*"([^"]+)"/
	]) || "trunk";
	return { spinR, spinT, spinB, rev: spinR, r: spinR, t: spinT };
}

function extractMqttConfig(html) {
	const body = String(html || "");
	if (!body) return null;
	const windowAfter = (marker, size) => {
		const idx = body.indexOf(marker);
		return idx === -1 ? "" : body.slice(idx, idx + (size || 1200));
	};
	const scopes = [
		windowAfter("MqttWebConfig", 1600),
		windowAfter("irisSeqID", 1600),
		windowAfter("iris_seq_id", 1600),
		body
	];
	const pick = (patterns) => {
		for (const scope of scopes) {
			if (!scope) continue;
			const value = firstMatch(scope, patterns);
			if (value) return value;
		}
		return null;
	};
	const endpoint = pick([
		/"endpoint"\s*:\s*"([^"]+)"/,
		/"mqttEndpoint"\s*:\s*"([^"]+)"/,
		/"mqtt_endpoint"\s*:\s*"([^"]+)"/,
		/(wss?:\\?\/\\?\/[^"'\s<>]+)/
	]);
	const irisSeqId = pick([
		/"irisSeqID"\s*:\s*"?(\d+)"?/,
		/"iris_seq_id"\s*:\s*"?(\d+)"?/,
		/"irisSeqId"\s*:\s*"?(\d+)"?/,
		/"sync_sequence_id"\s*:\s*"?(\d+)"?/
	]);
	const appId = pick([
		/"appID"\s*:\s*"?(\d+)"?/,
		/"app_id"\s*:\s*"?(\d+)"?/,
		/"appId"\s*:\s*"?(\d+)"?/
	]);
	const fbid = pick([
		/"fbid"\s*:\s*"?(\d+)"?/,
		/"fbID"\s*:\s*"?(\d+)"?/
	]);
	let region = pick([/"region"\s*:\s*"([^"]+)"/]);
	if (!region && endpoint) {
		const hostMatch = /^wss?:\/\/([^./]+)\./.exec(endpoint);
		if (hostMatch) region = hostMatch[1];
	}
	if (!endpoint && !irisSeqId && !appId) return null;
	return {
		endpoint,
		mqttEndpoint: endpoint,
		appID: appId,
		appId,
		fbid,
		irisSeqId,
		region
	};
}

const CHECKPOINT_MARKERS = [
	"checkpoint", "confirm your identity", "verify your identity",
	"confirm it's you", "suspicious behaviour", "suspicious behavior",
	"security check", "account has been locked", "account locked",
	"account suspended", "account disabled", "unusual activity",
	"manual review", "login blocked", "blocked the login",
	"please login and check", "we need to confirm"
];

function pageMarkers(html) {
	if (zkForensics && typeof zkForensics.collectPageMarkers === "function") {
		try {
			return zkForensics.collectPageMarkers(html);
		} catch (_) {
			/* fall through to local markers */
		}
	}
	const body = String(html || "");
	const text = body.toLowerCase();
	const strongLoggedIn = /"USER_ID"\s*:\s*"[1-9]\d*"/.test(body)
		|| /CurrentUserInitialData/.test(body);
	const confirmIdentity = text.includes("confirm your identity") || text.includes("verify your identity");
	const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(body);
	const title = titleMatch ? titleMatch[1].replace(/<[^>]*>/g, " ") : "";
	return {
		checkpoint: CHECKPOINT_MARKERS.some((m) => text.includes(m)),
		// ZK v2.8.4: strong checkpoint evidence only (see zkForensics
		// collectPageMarkers) — a bare "checkpoint" substring inside
		// logged-in script data is not a checkpoint verdict.
		checkpointStrong: confirmIdentity
			|| /<form[^>]+action=["'][^"']*\/checkpoint\//i.test(body)
			|| /id=["']checkpoint/i.test(body)
			|| /name=["']checkpoint/i.test(body)
			|| /checkpoint|confirm your identity|security check/i.test(title)
			|| text.includes("account has been locked")
			|| text.includes("account locked")
			|| text.includes("account suspended")
			|| text.includes("account disabled")
			|| text.includes("we need to confirm"),
		confirmIdentity,
		suspicious: text.includes("suspicious"),
		loginForm: /id=["']login_form["']/i.test(body)
			|| /<form[^>]+action=["'][^"']*\/login\//i.test(body)
			|| (/name=["']pass["']/i.test(body) && /name=["']email["']/i.test(body)),
		loggedInMarkers: strongLoggedIn || text.includes("/logout"),
		strongLoggedIn,
		dtsgFound: Boolean(extractFbDtsg(body))
	};
}

/**
 * Classify a homepage fetch:
 * "checkpoint" | "auth" | "ok" | "network" | "unknown".
 *
 * ZK v2.7.3: "ok" now requires positive evidence (logged-in markers
 * or an fb_dtsg token on the page). The old `hasCUser → ok` shortcut
 * produced shallow "login OK" results where the session held no
 * fb_dtsg at all and every GraphQL post went out tokenless (live
 * v2.7.2: HTTP 200 non-JSON, dtsgFound=no). A 200 page with neither
 * markers nor a login form is "unknown" — the caller tries the next
 * token surface instead of declaring success or death.
 */
function classifyHomepage(html, status, finalUrl, jar, opts = {}) {
	const body = String(html || "");
	const url = String(finalUrl || "");
	const markers = pageMarkers(body);
	const hasCUser = jar && typeof jar.has === "function" ? jar.has("c_user") : null;
	// ZK v2.8.4: actual fb_dtsg extraction (opts.dtsgExtracted from
	// the probe, or the marker scan) is positive logged-in evidence
	// and outranks weak checkpoint substrings. Live v2.8.3: the www
	// home HTML of a session the former nx engine logged in with contained the
	// bare substring "checkpoint" in script data; the old order
	// (checkpoint before ok, tokens applied only on ok) classified
	// it checkpoint and never extracted the token.
	const dtsgExtracted = opts.dtsgExtracted != null ? Boolean(opts.dtsgExtracted) : markers.dtsgFound;
	const strongLoggedIn = Boolean(markers.strongLoggedIn);
	const checkpointUrl = /\/checkpoint\//i.test(url);
	const checkpointStrong = checkpointUrl || Boolean(markers.checkpointStrong);
	if (status != null && (status >= 500 || status === 429 || status === 0)) {
		if (checkpointStrong) return "checkpoint";
		return "network";
	}
	if (checkpointStrong) return "checkpoint";
	if (markers.loginForm) return "auth";
	// a redirect landing on a /login URL is a rejected session even
	// when the form markup variant escapes the loginForm markers
	if (/\/login(\/|$|\?)/i.test(url)) return "auth";
	if (status === 401) return "auth";
	if (hasCUser === false) return "auth";
	if (dtsgExtracted || strongLoggedIn) return "ok";
	// weak checkpoint evidence (bare "checkpoint"/"suspicious"
	// substrings) decides only when the page carries no token and
	// no strong logged-in identity payload
	if (markers.checkpoint || markers.confirmIdentity || markers.suspicious) return "checkpoint";
	if (markers.loggedInMarkers) return "unknown";
	return "unknown";
}

function classifiedError(message, zkErrorClass, details = {}) {
	let cls = zkErrorClass || "unknown";
	let msg = message;
	if (zkErrors && typeof zkErrors.classifyError === "function" && !zkErrorClass) {
		const classified = zkErrors.classifyError({ error: message, statusCode: details.statusCode, code: details.code });
		cls = classified.class;
		msg = classified.message;
	} else if (zkErrors && typeof zkErrors.redactSecrets === "function") {
		msg = zkErrors.redactSecrets(message);
	}
	const err = new Error(msg);
	err.name = cls === "checkpoint" ? "CHECKPOINT" : cls === "auth" ? "NOT_LOGGED_IN" : "ZkFcaError";
	err.error = msg;
	err.zkErrorClass = cls;
	err.zkSessionDead = cls === "auth" || cls === "checkpoint";
	err.code = details.code != null ? details.code : null;
	err.statusCode = details.statusCode != null ? details.statusCode : null;
	err.status = err.statusCode;
	if (details.zkReason) err.zkReason = details.zkReason;
	return err;
}

function asClassified(err, fallbackClass) {
	if (err && err.zkErrorClass) return err;
	const classified = zkErrors && typeof zkErrors.classifyError === "function"
		? zkErrors.classifyError(err)
		: { class: fallbackClass || "unknown", message: "Unexpected error", code: null, statusCode: null };
	const out = classifiedError(classified.message, classified.class, {
		code: classified.code,
		statusCode: classified.statusCode
	});
	if (err instanceof HttpError) out.response = err.response;
	return out;
}

function applyPageTokens(session, html) {
	const { token: fbDtsg, pattern: dtsgPattern } = extractFbDtsgWithPattern(html);
	if (fbDtsg) {
		session.fbDtsg = fbDtsg;
		session.dtsgPattern = dtsgPattern;
	}
	const lsd = extractLsd(html);
	if (lsd) session.lsd = lsd;
	const spin = extractSpin(html);
	if (spin.spinR) session.spinR = spin.spinR;
	if (spin.spinT) session.spinT = spin.spinT;
	if (spin.spinB) session.spinB = spin.spinB;
	const mqtt = extractMqttConfig(html);
	if (mqtt) {
		if (mqtt.endpoint) session.mqttEndpoint = mqtt.endpoint;
		if (mqtt.appID) session.mqttAppId = mqtt.appID;
		if (mqtt.irisSeqId) session.irisSeqId = mqtt.irisSeqId;
		if (mqtt.region) session.region = mqtt.region;
	}
	if (typeof session.syncIdentityFromJar === "function") session.syncIdentityFromJar();
	return { fbDtsg, lsd, spin, mqtt };
}

function logHomepage(deps, payload) {
	if (!deps || !deps.log) return;
	if (!zkForensics || typeof zkForensics.formatHomepageLine !== "function") return;
	try {
		const line = zkForensics.formatHomepageLine(payload);
		if (typeof deps.log === "function") deps.log(line);
		else if (typeof deps.log.info === "function") deps.log.info("fca-zk", line);
	} catch (_) {
		/* diagnostics must never break login */
	}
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
			/* diagnostics must never break login */
		}
	};
}

function pathnameOf(url) {
	try {
		return new URL(String(url || "")).pathname || "/";
	} catch (_) {
		return "/";
	}
}

function pageTitle(html) {
	if (zkForensics && typeof zkForensics.extractTitle === "function") {
		try {
			return zkForensics.extractTitle(html);
		} catch (_) {
			/* fall through */
		}
	}
	const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(String(html || ""));
	if (!m) return "";
	return m[1].replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim().slice(0, 80);
}

/**
 * One token-surface probe: fetch with a desktop UA, classify, apply
 * tokens, log a sanitized forensics line (status / dtsg pattern /
 * marker flags / title — never values or body).
 */
async function probeSurface(session, http, surface, deps) {
	const diag = makeDiagLogger(deps);
	let res;
	try {
		// ZK v2.8.4: page fetches use the browser-navigation header
		// profile (Accept: text/html, sec-fetch-mode: navigate, no
		// form Content-Type/Origin on a GET) — the legacy XHR shape
		// is not what a browser navigation looks like.
		res = await http.get(surface.url, {
			profile: "navigation",
			headers: { "User-Agent": surface.userAgent || DESKTOP_UA }
		});
	} catch (err) {
		const classified = asClassified(err, "network");
		diag(`dtsg surface=${surface.name} ok=no class=${classified.zkErrorClass} error=${classified.message}`);
		return { surface, error: classified, classification: "network", markers: null, dtsgFound: false };
	}
	const markers = pageMarkers(res.text);
	// ZK v2.8.4: extract fb_dtsg BEFORE the verdict. The old flow
	// classified first and applied tokens only on ok/unknown, so a
	// false-positive checkpoint verdict hid a perfectly good token
	// (live v2.8.3: dtsgFound=no logged for a session the former nx engine used).
	const extracted = extractFbDtsgWithPattern(res.text);
	const classification = classifyHomepage(res.text, res.status, res.finalUrl, session.jar, {
		dtsgExtracted: Boolean(extracted.token)
	});
	let dtsgPattern = null;
	if (classification === "ok" || classification === "unknown") {
		applyPageTokens(session, res.text);
		dtsgPattern = session.dtsgPattern;
	}
	const markerFlags = [
		markers.loggedInMarkers ? "loggedIn" : null,
		markers.loginForm ? "loginForm" : null,
		markers.checkpointStrong ? "checkpointStrong" : null,
		(markers.checkpoint || markers.confirmIdentity) ? "checkpoint" : null
	].filter(Boolean).join("+") || "none";
	diag(
		`dtsg surface=${surface.name} status=${res.status} path=${pathnameOf(res.finalUrl)} ` +
		`class=${classification} dtsgFound=${extracted.token ? "yes" : "no"} pattern=${dtsgPattern || extracted.pattern || "none"} ` +
		`markers=${markerFlags} title="${pageTitle(res.text)}"`
	);
	return { surface, res, classification, markers, dtsgFound: Boolean(session.fbDtsg) };
}

function tokenSurfaces(deps) {
	// ZK v2.8.4: least-challenging surfaces first — /me (a light
	// redirect to the profile) and /messages/ establish the session
	// before the heavy www home page is asked for tokens.
	return [
		{ name: "me", url: deps.meUrl || ME_URL },
		{ name: "messages", url: deps.messagesUrl || MESSAGES_URL },
		{ name: "home", url: deps.homepageUrl || HOMEPAGE_URL },
		{ name: "mobile", url: deps.mobileUrl || MOBILE_URL, userAgent: MOBILE_UA }
	];
}

/**
 * Last-resort fb_dtsg source: the /ajax/dtsg/ JSON endpoint. Returns
 * true when a token was stored. Auth/checkpoint verdicts throw.
 */
async function fetchAjaxDtsg(session, http, deps) {
	const diag = makeDiagLogger(deps);
	const url = deps.ajaxDtsgUrl || AJAX_DTSG_URL;
	let res;
	try {
		res = await http.get(url, { profile: "xhr", headers: { "User-Agent": DESKTOP_UA } });
	} catch (err) {
		const classified = asClassified(err, "network");
		diag(`dtsg surface=ajax ok=no class=${classified.zkErrorClass} error=${classified.message}`);
		return false;
	}
	const markers = pageMarkers(res.text);
	const classification = classifyHomepage(res.text, res.status, res.finalUrl, session.jar, {
		dtsgExtracted: Boolean(extractFbDtsg(res.text))
	});
	let token = null;
	let pattern = null;
	// JSON payload first: {"payload":{"token":"..."}} shapes
	try {
		const { parseFacebookJson } = require("./http");
		const parsed = parseFacebookJson(res.text);
		const findToken = (node, depth) => {
			if (node == null || typeof node !== "object" || depth > 6) return null;
			if (!Array.isArray(node)) {
				for (const key of ["token", "fb_dtsg", "fbDtsg"]) {
					if (typeof node[key] === "string" && node[key]) return node[key];
				}
			}
			for (const value of Array.isArray(node) ? node : Object.values(node)) {
				const found = findToken(value, depth + 1);
				if (found) return found;
			}
			return null;
		};
		token = findToken(parsed, 0);
		if (token) pattern = "ajax-json";
	} catch (_) {
		/* HTML fallback below */
	}
	if (!token) {
		const extracted = extractFbDtsgWithPattern(res.text);
		token = extracted.token;
		pattern = extracted.pattern;
	}
	diag(
		`dtsg surface=ajax status=${res.status} path=${pathnameOf(res.finalUrl)} ` +
		`class=${classification} dtsgFound=${token ? "yes" : "no"} pattern=${pattern || "none"} ` +
		`markers=${markers.loginForm ? "loginForm" : (markers.checkpoint || markers.confirmIdentity) ? "checkpoint" : markers.loggedInMarkers ? "loggedIn" : "none"} title="${pageTitle(res.text)}"`
	);
	if (classification === "checkpoint") {
		throw classifiedError("Facebook checkpoint / identity verification required", "checkpoint", { statusCode: res.status });
	}
	if (token) {
		session.fbDtsg = token;
		session.dtsgPattern = pattern;
		session.dtsgMissing = false;
		return true;
	}
	if (classification === "auth" || markers.loginForm) {
		throw classifiedError("Session not accepted (logged out or cookie expired)", "auth", { statusCode: res.status });
	}
	return false;
}

/**
 * Walk every token surface (home → messages → me → mobile →
 * /ajax/dtsg/) until fb_dtsg is held. Checkpoint/auth verdicts throw
 * immediately; network failures move to the next surface. Returns
 * { found, sawLoggedInMarkers, lastNetworkError }.
 */
async function huntFbDtsg(session, http, deps) {
	let sawLoggedInMarkers = false;
	let lastNetworkError = null;
	let checkpointVerdict = null;
	for (const surface of tokenSurfaces(deps)) {
		const probe = await probeSurface(session, http, surface, deps);
		if (probe.error) {
			lastNetworkError = probe.error;
			continue;
		}
		if (probe.markers && probe.markers.loggedInMarkers) sawLoggedInMarkers = true;
		if (probe.classification === "checkpoint") {
			// ZK v2.8.4: a checkpoint verdict on ONE surface no
			// longer aborts the hunt — an interstitial variant on a
			// single surface must not hide tokens another surface
			// serves. The verdict is remembered and thrown only if
			// no surface (and not /ajax/dtsg/) yields a token.
			checkpointVerdict = classifiedError("Facebook checkpoint / identity verification required", "checkpoint", { statusCode: probe.res.status });
			continue;
		}
		if (probe.classification === "auth" || !session.jar.has("c_user")) {
			throw classifiedError("Session not accepted (logged out or cookie expired)", "auth", { statusCode: probe.res.status });
		}
		if (probe.classification === "network") {
			lastNetworkError = classifiedError(`Facebook page unavailable (HTTP ${probe.res.status})`, "network", { statusCode: probe.res.status });
			continue;
		}
		if (session.fbDtsg) return { found: true, sawLoggedInMarkers, lastNetworkError };
	}
	if (await fetchAjaxDtsg(session, http, deps)) {
		return { found: true, sawLoggedInMarkers: true, lastNetworkError };
	}
	if (checkpointVerdict && !session.fbDtsg) throw checkpointVerdict;
	return { found: Boolean(session.fbDtsg), sawLoggedInMarkers, lastNetworkError };
}

function appStateFromCredentials(credentials) {
	if (credentials == null) return null;
	if (Array.isArray(credentials) || typeof credentials === "string") return credentials;
	if (typeof credentials === "object") {
		if (credentials.appState != null) return credentials.appState;
		if (credentials.Cookie != null) return credentials.Cookie;
		if (credentials.cookie != null) return credentials.cookie;
		return credentials;
	}
	return null;
}

/**
 * Log in with appState cookies. Returns the ZK session (not a full
 * api — the engine facade is wired by the parent integration).
 * Throws classified errors: auth (missing/rejected cookies),
 * checkpoint (Facebook security check), network (transport/5xx).
 */
async function loginWithAppState(credentials, options, deps = {}) {
	if (options && typeof options === "object" && (options.fetchImpl || options.http || options.homepageUrl) && !deps.fetchImpl && !deps.http) {
		deps = { ...options, ...deps };
		options = options.options || {};
	}
	const session = deps.session || createSession({
		appState: appStateFromCredentials(credentials),
		options,
		deps
	});
	const missing = [];
	if (!session.jar.has("c_user")) missing.push("c_user");
	if (!session.jar.has("xs")) missing.push("xs");
	if (missing.length) {
		throw classifiedError(
			`AppState is missing required cookies (${missing.join(", ")}) — a fresh cookie is needed`,
			"auth",
			{ zkReason: "missing_cookies" }
		);
	}
	const http = deps.http || createHttpClient(session, deps);
	session.http = http;
	const diag = makeDiagLogger(deps);

	// ZK v2.7.3: hunt fb_dtsg across every token surface before
	// declaring login success. A session without fb_dtsg cannot make
	// a single valid GraphQL post, so "login OK" without one is a
	// lie that surfaces later as endless network-class probe failures.
	const hunt = await huntFbDtsg(session, http, deps);
	if (!hunt.found) {
		if (hunt.lastNetworkError && !hunt.sawLoggedInMarkers) throw hunt.lastNetworkError;
		if (!hunt.sawLoggedInMarkers) {
			diag("login failed class=auth reason=dtsg_and_markers_absent");
			throw classifiedError(
				"Session not accepted (logged out or cookie expired)",
				"auth",
				{ zkReason: "dtsg_and_markers_absent" }
			);
		}
		diag("login failed class=unknown reason=dtsg_not_found");
		throw classifiedError(
			"fb_dtsg not found on any Facebook surface — cannot start GraphQL session",
			"unknown",
			{ zkReason: "dtsg_not_found" }
		);
	}
	session.dtsgMissing = false;
	diag(`login ok dtsgFound=yes pattern=${session.dtsgPattern || "none"}`);
	return session;
}

/**
 * Refresh fb_dtsg (and lsd/spin/MQTT config) from the homepage,
 * falling back to the messages page once. Returns true when a
 * fb_dtsg is held afterwards, false when none could be extracted;
 * throws classified errors for auth/checkpoint/network failures.
 */
async function refreshFbDtsg(session, http, deps = {}) {
	if (!session) throw classifiedError("refreshFbDtsg requires a session", "validation");
	const client = http || session.http || createHttpClient(session, deps);
	// ZK v2.7.3: same multi-surface hunt as login (home → messages →
	// me → mobile → /ajax/dtsg/), desktop UA, per-surface forensics.
	// A stale token is cleared first so "found" means freshly found.
	const previous = session.fbDtsg;
	session.fbDtsg = null;
	session.dtsgPattern = null;
	const hunt = await huntFbDtsg(session, client, deps);
	if (hunt.found) {
		session.dtsgMissing = false;
		return true;
	}
	if (hunt.lastNetworkError && !hunt.sawLoggedInMarkers) {
		session.fbDtsg = previous || null;
		throw hunt.lastNetworkError;
	}
	if (!hunt.sawLoggedInMarkers) {
		throw classifiedError(
			"Session not accepted (logged out or cookie expired)",
			"auth",
			{ zkReason: "dtsg_and_markers_absent" }
		);
	}
	session.dtsgMissing = true;
	return false;
}

module.exports = {
	extractFbDtsg,
	extractFbDtsgWithPattern,
	DTSG_PATTERNS,
	extractLsd,
	extractSpin,
	extractMqttConfig,
	classifyHomepage,
	loginWithAppState,
	refreshFbDtsg,
	huntFbDtsg,
	fetchAjaxDtsg,
	applyPageTokens,
	unescapeFbValue,
	HOMEPAGE_URL,
	MESSAGES_URL,
	ME_URL,
	MOBILE_URL,
	AJAX_DTSG_URL,
	DESKTOP_UA,
	MOBILE_UA,
	tokenSurfaces,
	probeSurface
};
