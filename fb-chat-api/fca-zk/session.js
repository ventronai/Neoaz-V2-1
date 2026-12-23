"use strict";

/**
 * FCA ZK engine — session & cookie jar (original ZK code, Part A)
 *
 * Owns everything about the Facebook cookie session: appState
 * normalisation, a small RFC6265-ish cookie jar (domain / path /
 * secure / expiry matching), and the session object the rest of the
 * FCA ZK engine (http, login, graphql, info, listen) shares.
 *
 * SECURITY: cookie VALUES live only inside the jar / session and in
 * getAppState() output (which the caller persists). Nothing here logs
 * a value; keyNames() exposes names only.
 */

// Canonical fingerprint: bot/login/zkFingerprint.js owns the
// one desktop UA for the whole bot (v2.9.28). This copy exists
// so FCA ZK stays standalone; tests assert the strings match.
const DEFAULT_USER_AGENT =
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const DEFAULT_OPTIONS = Object.freeze({
	userAgent: DEFAULT_USER_AGENT,
	// ZK note: proxy is accepted for option compatibility but ignored
	// by the ZK engine (Node fetch has no built-in proxy support and
	// ZK recovery owns transport policy). Stored, never applied.
	proxy: null,
	online: true,
	selfListen: false,
	selfListenEvent: false,
	listenEvents: true,
	listenTyping: true,
	updatePresence: true,
	forceLogin: false,
	autoMarkDelivery: true,
	autoMarkRead: false,
	autoReconnect: true,
	emitReady: false,
	logLevel: "silent",
	pageID: null
});

const BOOLEAN_OPTION_KEYS = [
	"online", "selfListen", "selfListenEvent", "listenEvents",
	"listenTyping", "updatePresence", "forceLogin", "autoMarkDelivery",
	"autoMarkRead", "autoReconnect", "emitReady"
];

function normalizeOptions(options, base) {
	const out = { ...(base || DEFAULT_OPTIONS) };
	if (!options || typeof options !== "object") return out;
	for (const key of Object.keys(options)) {
		const value = options[key];
		if (value === undefined) continue;
		if (BOOLEAN_OPTION_KEYS.includes(key)) out[key] = Boolean(value);
		else if (key === "userAgent") out.userAgent = typeof value === "string" && value ? value : out.userAgent;
		else if (key === "pageID") out.pageID = value == null || value === "" ? null : String(value);
		else out[key] = value; // proxy, logLevel, and forward-compatible extras
	}
	return out;
}

function toIso(value) {
	if (value == null || value === "") return null;
	if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value.toISOString();
	if (typeof value === "number" && Number.isFinite(value)) {
		// seconds-since-epoch values are < 1e12 for any realistic date
		const ms = value < 1e12 ? value * 1000 : value;
		const d = new Date(ms);
		return Number.isNaN(d.getTime()) ? null : d.toISOString();
	}
	const d = new Date(String(value));
	return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function normalizeDomain(domain, fallback) {
	let d = String(domain == null || domain === "" ? (fallback || "facebook.com") : domain)
		.trim()
		.toLowerCase();
	if (d.startsWith(".")) d = d.slice(1);
	return d || "facebook.com";
}

function normalizeOneCookie(raw, fallbackDomain) {
	if (!raw || typeof raw !== "object") return null;
	const key = String(raw.key || raw.name || "").trim();
	if (!key || raw.value == null || String(raw.value) === "") return null;
	const now = new Date().toISOString();
	// appState domains are domain-cookies unless hostOnly is explicit:
	// "facebook.com" (with or without the leading dot) must match
	// www.facebook.com, matching how C3C/fbstate exports behave.
	const hostOnly = raw.hostOnly != null ? Boolean(raw.hostOnly) : false;
	const cookie = {
		key,
		value: String(raw.value),
		domain: normalizeDomain(raw.domain, fallbackDomain),
		path: typeof raw.path === "string" && raw.path.startsWith("/") ? raw.path : "/",
		hostOnly,
		creation: toIso(raw.creation) || now,
		lastAccessed: toIso(raw.lastAccessed) || now,
		secure: raw.secure != null ? Boolean(raw.secure) : false,
		httpOnly: raw.httpOnly != null ? Boolean(raw.httpOnly) : false
	};
	const expires = toIso(raw.expires != null ? raw.expires : raw.expirationDate);
	if (expires) cookie.expires = expires;
	return cookie;
}

function parseCookieHeaderString(header) {
	const out = [];
	for (const pair of String(header).split(";")) {
		const eq = pair.indexOf("=");
		if (eq <= 0) continue;
		const key = pair.slice(0, eq).trim();
		const value = pair.slice(eq + 1).trim();
		if (!key || !value) continue;
		// skip attribute-looking fragments if a Set-Cookie string slips in
		if (/^(domain|path|expires|max-age|samesite|secure|httponly)$/i.test(key)) continue;
		out.push({ key, value, domain: "facebook.com", path: "/" });
	}
	return out;
}

/**
 * Normalise any accepted appState input into the canonical cookie
 * array: [{key, value, domain, path, hostOnly, creation,
 * lastAccessed, secure, httpOnly, expires?}], deduped by
 * key|domain|path (last occurrence wins). Accepts an appState array,
 * a JSON string of one, a raw Cookie header string, or {Cookie}.
 * Values are preserved verbatim and never logged.
 */
function normalizeAppState(input) {
	let list = null;
	if (input == null) return [];
	if (typeof input === "string") {
		const trimmed = input.trim();
		if (!trimmed) return [];
		if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
			try {
				list = normalizeAppState(JSON.parse(trimmed));
			} catch (_) {
				list = null; // fall through to cookie-header parsing
			}
		}
		if (!list) list = parseCookieHeaderString(trimmed);
	} else if (Array.isArray(input)) {
		list = input;
	} else if (typeof input === "object") {
		if (Array.isArray(input.appState)) list = input.appState;
		else if (typeof input.Cookie === "string") list = parseCookieHeaderString(input.Cookie);
		else if (typeof input.cookie === "string") list = parseCookieHeaderString(input.cookie);
		else if (input.key || input.name) list = [input];
		else {
			// plain {c_user: "...", xs: "..."} map
			list = Object.keys(input)
				.filter((k) => typeof input[k] === "string" && input[k] !== "")
				.map((k) => ({ key: k, value: input[k], domain: "facebook.com", path: "/" }));
		}
	}
	if (!list) return [];
	const byIdentity = new Map();
	for (const raw of list) {
		const cookie = normalizeOneCookie(raw);
		if (!cookie) continue;
		byIdentity.set(`${cookie.key}|${cookie.domain}|${cookie.path}`, cookie);
	}
	return [...byIdentity.values()];
}

function splitSetCookieHeader(header) {
	// Split a combined Set-Cookie value on commas that start a new
	// cookie (a token followed by "="), leaving Expires dates intact.
	const parts = [];
	let current = "";
	const str = String(header || "");
	for (let i = 0; i < str.length; i++) {
		const ch = str[i];
		if (ch === ",") {
			const rest = str.slice(i + 1);
			if (/^\s*[A-Za-z0-9!#$%&'*+\-.^_`|~]+=[^;]*(;|$)/.test(rest) || /^\s*[A-Za-z0-9!#$%&'*+\-.^_`|~]+=/.test(rest)) {
				// only split if the fragment so far looks like a cookie
				if (/=/.test(current)) {
					parts.push(current.trim());
					current = "";
					continue;
				}
			}
		}
		current += ch;
	}
	if (current.trim()) parts.push(current.trim());
	return parts;
}

class CookieJar {
	constructor(appState) {
		this._cookies = new Map(); // identity -> cookie
		if (appState != null) this.setFromAppState(appState);
	}

	_identity(cookie) {
		return `${cookie.key}|${cookie.domain}|${cookie.path}`;
	}

	setFromAppState(appState) {
		for (const cookie of normalizeAppState(appState)) this._store(cookie);
		return this;
	}

	_store(cookie) {
		if (cookie.expires && new Date(cookie.expires).getTime() <= Date.now()) {
			this._cookies.delete(this._identity(cookie));
			return;
		}
		this._cookies.set(this._identity(cookie), cookie);
	}

	/** Cookie VALUE for a name (first match), or undefined. */
	get(name) {
		const cookie = this.getCookie(name);
		return cookie ? cookie.value : undefined;
	}

	/** Full cookie object (copy) for a name, or undefined. */
	getCookie(name) {
		for (const cookie of this._cookies.values()) {
			if (cookie.key === name) {
				if (cookie.expires && new Date(cookie.expires).getTime() <= Date.now()) {
					this._cookies.delete(this._identity(cookie));
					continue;
				}
				return { ...cookie };
			}
		}
		return undefined;
	}

	has(name) {
		return this.get(name) !== undefined;
	}

	delete(name, domain, path) {
		for (const [identity, cookie] of [...this._cookies.entries()]) {
			if (cookie.key !== name) continue;
			if (domain && cookie.domain !== normalizeDomain(domain)) continue;
			if (path && cookie.path !== path) continue;
			this._cookies.delete(identity);
		}
		return this;
	}

	clear() {
		this._cookies.clear();
		return this;
	}

	keyNames() {
		return [...new Set([...this._cookies.values()].map((c) => c.key))];
	}

	/** Alias of headerFor (some ZK modules probe for this name). */
	getCookieString(url) {
		return this.headerFor(url);
	}

	exportAppState() {
		const now = Date.now();
		const out = [];
		for (const cookie of this._cookies.values()) {
			if (cookie.expires && new Date(cookie.expires).getTime() <= now) continue;
			out.push({ ...cookie });
		}
		return out;
	}

	_matches(cookie, url) {
		const host = url.hostname.toLowerCase();
		if (cookie.hostOnly) {
			if (host !== cookie.domain) return false;
		} else if (host !== cookie.domain && !host.endsWith(`.${cookie.domain}`)) {
			return false;
		}
		if (cookie.secure && url.protocol !== "https:" && url.protocol !== "wss:") return false;
		const reqPath = url.pathname || "/";
		const cPath = cookie.path || "/";
		if (reqPath === cPath) return true;
		if (reqPath.startsWith(cPath.endsWith("/") ? cPath : `${cPath}/`)) return true;
		return false;
	}

	/** Cookie header value for a URL, longest path first. */
	headerFor(url) {
		let parsed;
		try {
			parsed = new URL(String(url));
		} catch (_) {
			return "";
		}
		const now = Date.now();
		const matched = [];
		for (const cookie of this._cookies.values()) {
			if (cookie.expires && new Date(cookie.expires).getTime() <= now) {
				this._cookies.delete(this._identity(cookie));
				continue;
			}
			if (this._matches(cookie, parsed)) matched.push(cookie);
		}
		// ZK v2.8.1: legacy tough-cookie ordering — longest path
		// first, then insertion (creation) order. The old
		// alphabetical tiebreak produced a different Cookie header
		// byte sequence than the proven legacy jar for the same
		// appstate. Array.prototype.sort is stable, so sorting by
		// path length alone preserves Map insertion order.
		matched.sort((a, b) => b.path.length - a.path.length);
		return matched.map((c) => `${c.key}=${c.value}`).join("; ");
	}

	/** Store one Set-Cookie header string in the context of a URL. */
	setCookieHeader(header, url) {
		if (!header) return this;
		let parsed = null;
		try {
			parsed = new URL(String(url || "https://www.facebook.com/"));
		} catch (_) {
			parsed = new URL("https://www.facebook.com/");
		}
		const segments = String(header).split(";");
		const first = segments.shift() || "";
		const eq = first.indexOf("=");
		if (eq <= 0) return this;
		const key = first.slice(0, eq).trim();
		const value = first.slice(eq + 1).trim();
		if (!key) return this;
		const attrs = {};
		for (const segment of segments) {
			const aEq = segment.indexOf("=");
			if (aEq === -1) attrs[segment.trim().toLowerCase()] = true;
			else attrs[segment.slice(0, aEq).trim().toLowerCase()] = segment.slice(aEq + 1).trim();
		}
		const hostOnly = attrs.domain == null;
		const cookie = {
			key,
			value,
			domain: normalizeDomain(attrs.domain, parsed.hostname),
			path: typeof attrs.path === "string" && attrs.path.startsWith("/") ? attrs.path : "/",
			hostOnly,
			creation: new Date().toISOString(),
			lastAccessed: new Date().toISOString(),
			secure: attrs.secure === true,
			httpOnly: attrs.httponly === true
		};
		if (attrs["max-age"] != null && attrs["max-age"] !== true) {
			const seconds = Number(attrs["max-age"]);
			if (Number.isFinite(seconds)) {
				if (seconds <= 0) {
					this._cookies.delete(this._identity(cookie));
					return this;
				}
				cookie.expires = new Date(Date.now() + seconds * 1000).toISOString();
			}
		} else if (attrs.expires) {
			const iso = toIso(attrs.expires);
			if (iso) cookie.expires = iso;
		}
		// preserve original creation time on refresh of the same cookie
		const existing = this._cookies.get(this._identity(cookie));
		if (existing && existing.creation) cookie.creation = existing.creation;
		this._store(cookie);
		return this;
	}

	/**
	 * Store Set-Cookie values from fetch Headers, an array, a combined
	 * string, or a plain header object.
	 */
	setCookies(headers, url) {
		if (!headers) return this;
		let list = [];
		if (Array.isArray(headers)) {
			list = headers.flatMap((h) => splitSetCookieHeader(h));
		} else if (typeof headers === "string") {
			list = splitSetCookieHeader(headers);
		} else if (typeof headers.getSetCookie === "function") {
			try {
				list = headers.getSetCookie() || [];
			} catch (_) {
				list = [];
			}
		} else if (typeof headers.get === "function") {
			const combined = headers.get("set-cookie");
			if (combined) list = splitSetCookieHeader(combined);
		} else if (typeof headers === "object") {
			const raw = headers["set-cookie"] || headers["Set-Cookie"];
			if (Array.isArray(raw)) list = raw.flatMap((h) => splitSetCookieHeader(h));
			else if (typeof raw === "string") list = splitSetCookieHeader(raw);
		}
		for (const header of list) this.setCookieHeader(header, url);
		return this;
	}
}

function randomToken(bytes) {
	try {
		return require("crypto").randomBytes(bytes || 8).toString("hex");
	} catch (_) {
		return Math.random().toString(16).slice(2, 18);
	}
}

/**
 * UUID for the MQTT device id (`d` + `cid`). Facebook's gateway
 * expects a GUID-shaped device id; a bare hex token (the old
 * randomToken) is one of the connect-parameter gaps behind the
 * v2.7.1 listener dying ~1s after connect.
 */
function newGuid() {
	try {
		const crypto = require("crypto");
		if (typeof crypto.randomUUID === "function") return crypto.randomUUID();
	} catch (_) {
		/* fall through to manual GUID */
	}
	let seed = Date.now();
	return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
		const r = Math.floor((seed + Math.random() * 16) % 16);
		seed = Math.floor(seed / 16);
		return (c === "x" ? r : (r & 7) | 8).toString(16);
	});
}

/**
 * Create the shared FCA ZK session. Accepts {appState, options, deps}
 * (or, leniently, createSession(appState, options)).
 */
function createSession(arg, maybeOptions) {
	const input = arg && typeof arg === "object" && !Array.isArray(arg) && ("appState" in arg || "options" in arg || "deps" in arg || "Cookie" in arg)
		? arg
		: { appState: arg, options: maybeOptions };
	const jar = new CookieJar(input.appState != null ? input.appState : input.Cookie);
	const session = {
		jar,
		userID: jar.get("c_user") || "",
		iUserID: jar.get("i_user") || null,
		fbDtsg: null,
		dtsgPattern: null, // which extraction pattern found fbDtsg (name only, never the value)
		dtsgMissing: true,
		lsd: null,
		spinR: null,
		spinT: null,
		mqttEndpoint: null,
		mqttAppId: null,
		region: null,
		irisSeqId: null,
		clientID: newGuid(),
		// numeric session id, matching the shape Facebook's MQTT
		// username payload expects
		sessionId: String(Math.floor(100000000000000 + Math.random() * 900000000000000)),
		requestCounter: 0,
		options: normalizeOptions(input.options),
		deps: input.deps || {},
		setOptions(opts) {
			session.options = normalizeOptions(opts, session.options);
			return session.options;
		},
		getAppState() {
			return jar.exportAppState();
		},
		getCurrentUserID() {
			return jar.get("c_user") || session.userID || "";
		},
		keyNames() {
			return jar.keyNames();
		},
		/** Re-derive identity fields from the jar (after Set-Cookie updates). */
		syncIdentityFromJar() {
			const cUser = jar.get("c_user");
			if (cUser) session.userID = cUser;
			const iUser = jar.get("i_user");
			session.iUserID = iUser || null;
			return session;
		}
	};
	return session;
}

module.exports = {
	normalizeAppState,
	CookieJar,
	createSession,
	normalizeOptions,
	splitSetCookieHeader,
	newGuid,
	DEFAULT_OPTIONS,
	DEFAULT_USER_AGENT
};
