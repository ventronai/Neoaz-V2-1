"use strict";

/**
 * FCA ZK engine — HTTP transport (original ZK code, Part A)
 *
 * A thin fetch-based client bound to a ZK session: cookie header
 * injection from the jar, Set-Cookie capture back into the jar,
 * manual redirect following (max 5), AbortController timeouts, and
 * Facebook JSON unwrapping (for(;;); prefix).
 *
 * SECURITY: HttpError messages and .response carry only status,
 * pathname and header names — never cookie values, request bodies or
 * response bodies.
 */

let zkErrors = null;
try {
	zkErrors = require("../src/zkErrors");
} catch (_) {
	zkErrors = null;
}
let zkSanitize = null;
try {
	zkSanitize = require("../../logger/zkSanitize.js");
} catch (_) {
	zkSanitize = null;
}

const { splitSetCookieHeader } = require("./session");

function safeText(value, max) {
	let text = String(value == null ? "" : value);
	if (zkErrors && typeof zkErrors.redactSecrets === "function") text = zkErrors.redactSecrets(text);
	if (zkSanitize && typeof zkSanitize.scrubString === "function") text = zkSanitize.scrubString(text);
	text = text.replace(/https?:\/\/\S+/gi, "[url]").replace(/\s+/g, " ").trim();
	return text.slice(0, max || 200);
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

function pathnameOf(url) {
	try {
		return new URL(String(url)).pathname || "/";
	} catch (_) {
		return "/";
	}
}

class HttpError extends Error {
	constructor(message, details = {}) {
		super(safeText(message || "HTTP request failed"));
		this.name = "HttpError";
		this.statusCode = details.statusCode != null ? details.statusCode : (details.status != null ? details.status : 0);
		this.status = this.statusCode;
		this.code = details.code != null ? details.code : null;
		this.zkErrorClass = details.zkErrorClass || classify(this).class || "unknown";
		this.error = this.message; // legacy FCA error shape
		this.response = {
			status: this.statusCode,
			statusCode: this.statusCode,
			finalUrl: details.finalUrl ? pathnameOf(details.finalUrl) : null,
			headerNames: Array.isArray(details.headerNames) ? details.headerNames : []
		};
		if (details.causeName) this.causeName = safeText(details.causeName, 60);
	}
}

function headerNamesOf(headers) {
	const names = [];
	try {
		if (headers && typeof headers.forEach === "function") headers.forEach((v, k) => names.push(String(k).toLowerCase()));
		else if (headers && typeof headers === "object") names.push(...Object.keys(headers).map((k) => k.toLowerCase()));
	} catch (_) {
		/* header names are diagnostic only */
	}
	return [...new Set(names)].slice(0, 30);
}

function extractSetCookies(headers) {
	if (!headers) return [];
	if (typeof headers.getSetCookie === "function") {
		try {
			const list = headers.getSetCookie();
			if (Array.isArray(list) && list.length) return list;
		} catch (_) {
			/* fall through to combined header */
		}
	}
	if (typeof headers.get === "function") {
		const combined = headers.get("set-cookie");
		if (combined) return splitSetCookieHeader(combined);
		return [];
	}
	if (typeof headers === "object") {
		const raw = headers["set-cookie"] || headers["Set-Cookie"];
		if (Array.isArray(raw)) return raw.flatMap((h) => splitSetCookieHeader(h));
		if (typeof raw === "string") return splitSetCookieHeader(raw);
	}
	return [];
}

/**
 * Parse a Facebook response body: strips the for(;;); anti-hijack
 * prefix, then JSON-parses objects/arrays (including newline-joined
 * JSON batches). Already-parsed values pass through. Throws a
 * sanitised HttpError on unparseable input.
 */
function parseFacebookJson(input) {
	if (input == null) return null;
	if (typeof input === "object") return input;
	let text = String(input).trim();
	if (!text) return null;
	// strip the for(;;); anti-hijack prefix (tolerate spacing variants)
	for (;;) {
		const stripped = text.replace(/^\s*for\s*\(\s*;\s*;\s*\)\s*;\s*/, "");
		if (stripped === text) break;
		text = stripped;
	}
	try {
		return JSON.parse(text);
	} catch (_) {
		/* try newline batch below */
	}
	const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
	if (lines.length > 1) {
		const parsedLines = [];
		for (const line of lines) {
			try {
				parsedLines.push(JSON.parse(line.replace(/^for\(;;\);/, "")));
			} catch (_) {
				parsedLines.length = 0;
				break;
			}
		}
		if (parsedLines.length) return parsedLines;
	}
	throw new HttpError("Failed to parse Facebook JSON response", {
		code: "PARSE_ERROR",
		zkErrorClass: "unknown"
	});
}

/** jazoest checksum for an fb_dtsg token: "2" + sum of char codes. */
function computeJazoest(fbDtsg) {
	if (!fbDtsg) return "";
	let sum = 0;
	const str = String(fbDtsg);
	for (let i = 0; i < str.length; i++) sum += str.charCodeAt(i);
	return `2${sum}`;
}

/**
 * The common form fields Facebook's web endpoints expect on every
 * POST. Increments the session request counter (base36 __req).
 */
function buildCommonForm(session, extra) {
	const s = session || {};
	if (typeof s.requestCounter !== "number") s.requestCounter = 0;
	s.requestCounter += 1;
	const userID = (typeof s.getCurrentUserID === "function" ? s.getCurrentUserID() : s.userID) || "";
	const pageID = s.options && s.options.pageID;
	// Field set matched against the proven legacy makeDefaults
	// (fb-chat-api/utils.js): __user, __a=1, __req (base36 counter),
	// __rev (when a revision is known), fb_dtsg, jazoest — plus av
	// (actor id) and lsd when the session holds one. An empty lsd=
	// is worse than none, so it is only sent when present.
	const form = {
		av: pageID || s.iUserID || userID || "",
		__user: userID || "",
		__a: "1",
		__req: s.requestCounter.toString(36),
		dpr: "1",
		__ccg: "EXCELLENT",
		fb_dtsg: s.fbDtsg || "",
		jazoest: computeJazoest(s.fbDtsg)
	};
	if (s.lsd) form.lsd = s.lsd;
	// ZK v2.7.2: only send revision/spin fields we actually hold.
	// Present-but-empty __rev/__spin_* values (when homepage spin
	// extraction missed) make some GraphQL surfaces reject the
	// request outright; the proven legacy form omits spin entirely
	// and always carries a real revision when it sends __rev.
	if (s.spinR) {
		form.__rev = s.spinR;
		form.__spin_r = s.spinR;
		form.__spin_b = s.spinB || "trunk";
	}
	if (s.spinT) form.__spin_t = s.spinT;
	if (extra && typeof extra === "object") {
		for (const key of Object.keys(extra)) {
			if (extra[key] !== undefined) form[key] = extra[key];
		}
	}
	return form;
}

function formToParams(form) {
	if (form instanceof URLSearchParams) return form;
	const params = new URLSearchParams();
	if (typeof form === "string") return new URLSearchParams(form);
	if (!form || typeof form !== "object") return params;
	for (const key of Object.keys(form)) {
		const value = form[key];
		if (value === undefined || value === null) continue;
		if (Array.isArray(value)) {
			for (const item of value) params.append(key, stringifyField(item));
		} else {
			params.append(key, stringifyField(value));
		}
	}
	return params;
}

function stringifyField(value) {
	if (typeof value === "boolean") return value ? "true" : "false";
	if (value != null && typeof value === "object") return JSON.stringify(value);
	return String(value);
}

async function buildMultipart(multipart) {
	if (typeof FormData !== "undefined" && multipart instanceof FormData) return multipart;
	const fd = new FormData();
	if (!multipart || typeof multipart !== "object") return fd;
	for (const key of Object.keys(multipart)) {
		const value = multipart[key];
		if (value === undefined || value === null) continue;
		const items = Array.isArray(value) ? value : [value];
		for (const item of items) await appendMultipartItem(fd, key, item);
	}
	return fd;
}

async function appendMultipartItem(fd, key, item) {
	if (item == null) return;
	if (typeof item === "string" || typeof item === "number" || typeof item === "boolean") {
		fd.append(key, String(item));
		return;
	}
	if (Buffer.isBuffer(item) || item instanceof Uint8Array) {
		fd.append(key, new Blob([item]), "file");
		return;
	}
	if (typeof Blob !== "undefined" && item instanceof Blob) {
		fd.append(key, item, item.name || "file");
		return;
	}
	if (typeof item === "object") {
		let data = item.buffer || item.data || item.value;
		if (data == null && typeof item.path === "string") {
			data = await require("fs").promises.readFile(item.path);
		}
		if (data != null) {
			const filename = item.filename || item.fileName || item.name || "file";
			const type = item.contentType || item.content_type || item.type || undefined;
			const blob = Buffer.isBuffer(data) || data instanceof Uint8Array
				? new Blob([data], type ? { type } : undefined)
				: new Blob([String(data)], type ? { type } : undefined);
			fd.append(key, blob, filename);
			return;
		}
		fd.append(key, JSON.stringify(item));
	}
}

function hasHeader(headers, name) {
	return Object.keys(headers).some((k) => k.toLowerCase() === name);
}

/**
 * ZK v2.8.1 — Node http/https transport (the proven legacy wire
 * shape). The global fetch (undici) forcibly adds
 * `sec-fetch-mode: cors` and forbids overriding it or setting Host;
 * Facebook's edge answers that contradictory navigation shape with
 * HTTP 400 "Error" (live v2.7.3: every www surface 400 with a
 * session the former nx engine logged in with minutes earlier). The legacy
 * `request`-based transport sends no sec-fetch-mode at all, which
 * is why it works. This transport reproduces that wire format with
 * original code: explicit legacy headers (built in request()),
 * gzip/deflate decompression, manual redirects handled by the
 * caller loop, Set-Cookie capture via the returned header object.
 */
// v3.1.1: shared keep-alive agents for the Node
// transport. Without an agent every Facebook request
// (GraphQL, form POSTs, the attachment upload) paid a
// fresh TCP+TLS handshake; the upload host alone cost
// several hundred ms per media send. One pool per
// protocol, reused for the process life.
let httpKeepAliveAgent = null;
let httpsKeepAliveAgent = null;
function keepAliveAgentFor(protocol) {
	if (protocol === "http:") {
		if (!httpKeepAliveAgent) {
			httpKeepAliveAgent = new (require("http").Agent)({ keepAlive: true, maxSockets: 8 });
		}
		return httpKeepAliveAgent;
	}
	if (!httpsKeepAliveAgent) {
		httpsKeepAliveAgent = new (require("https").Agent)({ keepAlive: true, maxSockets: 8, scheduling: "lifo" });
	}
	return httpsKeepAliveAgent;
}

// v3.1.1: warm one host's pooled connection (DNS + TCP
// + TLS) so the next real request to it skips the
// handshake. A bare HEAD with no cookies; any response
// (even 404/405) counts as warm. Fire-and-forget safe:
// resolves false on failure, never throws.
function warmHttpHost(url, timeoutMs = 2000) {
	return new Promise((resolve) => {
		let parsed;
		try {
			parsed = new URL(String(url));
		} catch (_) {
			resolve(false);
			return;
		}
		const lib = parsed.protocol === "http:" ? require("http") : require("https");
		let done = false;
		const finish = (ok) => {
			if (done) return;
			done = true;
			resolve(ok);
		};
		try {
			const req = lib.request({
				protocol: parsed.protocol,
				hostname: parsed.hostname,
				port: parsed.port || undefined,
				path: `${parsed.pathname || "/"}${parsed.search || ""}`,
				method: "HEAD",
				agent: keepAliveAgentFor(parsed.protocol),
				timeout: timeoutMs
			}, (res) => {
				res.resume();
				res.on("end", () => finish(true));
				res.on("error", () => finish(false));
			});
			req.on("timeout", () => { req.destroy(); finish(false); });
			req.on("error", () => finish(false));
			req.end();
		} catch (_) {
			finish(false);
		}
	});
}

function nodeTransport(url, opts = {}) {
	return new Promise((resolve, reject) => {
		let parsed;
		try {
			parsed = new URL(String(url));
		} catch (err) {
			reject(err);
			return;
		}
		const lib = parsed.protocol === "http:" ? require("http") : require("https");
		const body = opts.body;
		const headers = { ...(opts.headers || {}) };
		let payload = null;
		if (body != null && opts.method !== "GET" && opts.method !== "HEAD") {
			payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body), "utf8");
			if (!hasHeader(headers, "content-length")) headers["Content-Length"] = String(payload.length);
		}
		const req = lib.request({
			protocol: parsed.protocol,
			hostname: parsed.hostname,
			port: parsed.port || undefined,
			path: `${parsed.pathname || "/"}${parsed.search || ""}`,
			method: opts.method || "GET",
			headers,
			agent: keepAliveAgentFor(parsed.protocol),
			timeout: opts.timeoutMs > 0 ? opts.timeoutMs : undefined
		}, (res) => {
			const chunks = [];
			res.on("data", (chunk) => chunks.push(chunk));
			res.on("error", reject);
			res.on("end", () => {
				let buf = Buffer.concat(chunks);
				const encoding = String(res.headers["content-encoding"] || "").toLowerCase();
				const finish = (finalBuf) => {
					const rawHeaders = res.headers || {};
					resolve({
						status: res.statusCode || 0,
						headers: {
							get(name) {
								const v = rawHeaders[String(name).toLowerCase()];
								if (Array.isArray(v)) return v.join(", ");
								return v == null ? null : v;
							},
							getSetCookie() {
								const v = rawHeaders["set-cookie"];
								return Array.isArray(v) ? v : v ? [v] : [];
							},
							forEach(cb) {
								for (const k of Object.keys(rawHeaders)) cb(rawHeaders[k], k);
							},
							...rawHeaders
						},
						text: async () => finalBuf.toString("utf8")
					});
				};
				if (encoding.includes("gzip") || encoding.includes("deflate") || encoding.includes("br")) {
					const zlib = require("zlib");
					const inflate = encoding.includes("br") ? zlib.brotliDecompress
						: encoding.includes("gzip") ? zlib.gunzip : zlib.inflate;
					inflate(buf, (err, out) => finish(err ? buf : out));
				} else {
					finish(buf);
				}
			});
		});
		req.on("timeout", () => {
			const err = new Error(`Request timed out after ${opts.timeoutMs}ms`);
			err.code = "ETIMEDOUT";
			err.name = "TimeoutError";
			req.destroy(err);
		});
		req.on("error", reject);
		if (opts.signal) {
			if (opts.signal.aborted) {
				req.destroy(new Error("aborted"));
				return;
			}
			opts.signal.addEventListener("abort", () => req.destroy(new Error("aborted")), { once: true });
		}
		if (payload) req.write(payload);
		req.end();
	});
}

/** Serialise a FormData body for the Node transport. */
async function serializeMultipart(formData) {
	const boundary = `----ZKFormBoundary${require("crypto").randomBytes(12).toString("hex")}`;
	// v2.9.95: disposition name/filename must never carry
	// a quote or CRLF into the header line (the legacy
	// form-data library escapes these; raw interpolation
	// would corrupt the part header).
	const dispositionValue = (v) => String(v == null ? "" : v).replace(/["\r\n]/g, "_");
	const chunks = [];
	for (const [rawName, value] of formData.entries()) {
		const name = dispositionValue(rawName);
		if (value != null && typeof value === "object" && typeof value.arrayBuffer === "function") {
			const filename = dispositionValue(value.name || "file");
			const type = value.type || "application/octet-stream";
			chunks.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${name}"; filename="${filename}"\r\nContent-Type: ${type}\r\n\r\n`, "utf8"));
			chunks.push(Buffer.from(await value.arrayBuffer()));
			chunks.push(Buffer.from("\r\n", "utf8"));
		} else {
			chunks.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${String(value)}\r\n`, "utf8"));
		}
	}
	chunks.push(Buffer.from(`--${boundary}--\r\n`, "utf8"));
	return { body: Buffer.concat(chunks), contentType: `multipart/form-data; boundary=${boundary}` };
}

/** Sanitized diagnostics logger for HTTP 400 forensics (names only). */
function makeHttpDiag(deps) {
	const injected = deps && deps.log;
	return function diag(line) {
		const text = `[FCA ZK] ${line} (ZK Bot)`;
		try {
			if (typeof injected === "function") injected(text);
			else if (injected && typeof injected.info === "function") injected.info("fca-zk", text);
			else require("npmlog").info("fca-zk", text);
		} catch (_) {
			/* diagnostics must never break requests */
		}
	};
}

function createHttpClient(session, deps = {}) {
	// ZK v2.8.1: default transport is the Node http/https wire
	// shape (see nodeTransport). deps.fetchImpl remains as an
	// explicit test seam only — live traffic never uses undici
	// fetch, whose forced `sec-fetch-mode: cors` Facebook 400s.
	const fetchImpl = deps.fetchImpl || null;
	const useNodeTransport = !fetchImpl;
	const timeoutMs = deps.timeoutMs != null ? deps.timeoutMs : 30000;
	const defaultMaxRedirects = deps.maxRedirects != null ? deps.maxRedirects : 5;
	const diag = makeHttpDiag(deps);

	async function request(opts = {}) {
		const method0 = String(opts.method || "GET").toUpperCase();
		let currentUrl = String(opts.url || "");
		if (!currentUrl) throw new HttpError("Request URL is required", { zkErrorClass: "validation", code: "NO_URL" });
		const followRedirects = opts.redirect !== false && opts.redirect !== "manual" && opts.redirect !== "error";
		const maxRedirects = typeof opts.redirect === "number" ? opts.redirect : defaultMaxRedirects;
		const perRequestTimeout = opts.timeoutMs != null ? opts.timeoutMs : timeoutMs;

		let method = method0;
		let body;
		const baseHeaders = { ...(opts.headers || {}) };
		if (opts.multipart != null) {
			const fd = await buildMultipart(opts.multipart);
			if (useNodeTransport) {
				const serialized = await serializeMultipart(fd);
				body = serialized.body;
				if (!hasHeader(baseHeaders, "content-type")) baseHeaders["Content-Type"] = serialized.contentType;
			} else {
				body = fd;
			}
		} else if (opts.json !== undefined) {
			body = typeof opts.json === "string" ? opts.json : JSON.stringify(opts.json);
			if (!hasHeader(baseHeaders, "content-type")) baseHeaders["Content-Type"] = "application/json";
		} else if (opts.form !== undefined) {
			body = formToParams(opts.form).toString();
			if (!hasHeader(baseHeaders, "content-type")) baseHeaders["Content-Type"] = "application/x-www-form-urlencoded";
		} else if (opts.body !== undefined) {
			body = opts.body;
		}

		const controller = new AbortController();
		const timer = perRequestTimeout > 0
			? setTimeout(() => controller.abort(), perRequestTimeout)
			: null;
		if (timer && typeof timer.unref === "function") timer.unref();

		let redirects = 0;
		try {
			// manual redirect loop so cookies update on every hop
			while (true) {
				// ZK v2.8.1: header set matched to the proven legacy
				// getHeaders (fb-chat-api/utils.js): Content-Type,
				// Referer, Host, Origin, User-Agent, Connection,
				// sec-fetch-site — on every method, GET included.
				// No Accept/Accept-Language (legacy sends none) and
				// no sec-fetch-mode (undici forced "cors", which
				// Facebook's edge rejects with HTTP 400).
				const headers = { ...baseHeaders };
				let host = "";
				try {
					host = new URL(currentUrl).host;
				} catch (_) { /* host stays empty; transport will fail loudly */ }
				// ZK v2.8.4: header profiles. "navigation" reproduces a
				// browser page navigation (what a user opening
				// facebook.com sends); "xhr" reproduces a same-origin
				// fetch/XHR. The default (no profile) keeps the proven
				// legacy XHR shape for GraphQL/form POSTs. Sending the
				// legacy form shape (Content-Type + Origin, no Accept)
				// on a page GET is not a shape any browser produces.
				const profile = opts.profile;
				if (profile === "navigation") {
					if (!hasHeader(headers, "accept")) headers.Accept = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8";
					if (!hasHeader(headers, "accept-language")) headers["Accept-Language"] = "en-US,en;q=0.9";
					if (!hasHeader(headers, "upgrade-insecure-requests")) headers["Upgrade-Insecure-Requests"] = "1";
					if (!hasHeader(headers, "sec-fetch-dest")) headers["sec-fetch-dest"] = "document";
					if (!hasHeader(headers, "sec-fetch-mode")) headers["sec-fetch-mode"] = "navigate";
					if (!hasHeader(headers, "sec-fetch-site")) headers["sec-fetch-site"] = redirects > 0 ? "same-origin" : "none";
					if (!hasHeader(headers, "sec-fetch-user")) headers["sec-fetch-user"] = "?1";
					// a navigation GET carries no Content-Type and no Origin
					delete headers["Content-Type"];
					delete headers["content-type"];
					delete headers.Origin;
					delete headers.origin;
				} else if (profile === "xhr") {
					if (!hasHeader(headers, "accept")) headers.Accept = "*/*";
					if (!hasHeader(headers, "accept-language")) headers["Accept-Language"] = "en-US,en;q=0.9";
					if (!hasHeader(headers, "sec-fetch-dest")) headers["sec-fetch-dest"] = "empty";
					if (!hasHeader(headers, "sec-fetch-mode")) headers["sec-fetch-mode"] = "cors";
					if (!hasHeader(headers, "sec-fetch-site")) headers["sec-fetch-site"] = "same-origin";
					if (!hasHeader(headers, "referer")) headers.Referer = "https://www.facebook.com/";
					if (!hasHeader(headers, "origin")) headers.Origin = "https://www.facebook.com";
				} else {
					if (!hasHeader(headers, "content-type")) headers["Content-Type"] = "application/x-www-form-urlencoded";
					if (!hasHeader(headers, "referer")) headers.Referer = "https://www.facebook.com/";
					if (!hasHeader(headers, "origin")) headers.Origin = "https://www.facebook.com";
					if (!hasHeader(headers, "sec-fetch-site")) headers["sec-fetch-site"] = "same-origin";
				}
				if (host && !hasHeader(headers, "host")) headers.Host = host;
				if (!hasHeader(headers, "user-agent")) {
					headers["User-Agent"] = (session && session.options && session.options.userAgent) || "Mozilla/5.0";
				}
				// v2.9.28: one consistent en-US language profile
				// (zkFingerprint) on every Facebook request.
				if (!hasHeader(headers, "accept-language")) headers["Accept-Language"] = "en-US,en;q=0.9";
				if (!hasHeader(headers, "connection")) headers.Connection = "keep-alive";
				if (!hasHeader(headers, "accept-encoding")) headers["Accept-Encoding"] = "gzip, deflate";
				if (session && session.region && !hasHeader(headers, "x-msgr-region")) {
					headers["X-MSGR-Region"] = session.region;
				}
				if (!hasHeader(headers, "cookie") && session && session.jar) {
					const cookieHeader = session.jar.headerFor(currentUrl);
					if (cookieHeader) headers.Cookie = cookieHeader;
				}
				const sendBody = method === "GET" || method === "HEAD" ? undefined : body;
				let res;
				try {
					res = useNodeTransport
						? await nodeTransport(currentUrl, {
							method,
							headers,
							body: sendBody,
							timeoutMs: perRequestTimeout,
							signal: controller.signal
						})
						: await fetchImpl(currentUrl, {
							method,
							headers,
							body: sendBody,
							redirect: "manual",
							signal: controller.signal
						});
				} catch (err) {
					if (controller.signal.aborted || (err && (err.name === "AbortError" || err.code === "ABORT_ERR"))) {
						throw new HttpError(`Request timed out after ${perRequestTimeout}ms`, {
							zkErrorClass: "network",
							code: "ETIMEDOUT",
							finalUrl: currentUrl,
							causeName: err && err.name
						});
					}
					const classified = classify(err);
					throw new HttpError(classified.message || "Network request failed", {
						zkErrorClass: classified.class === "unknown" ? "network" : classified.class,
						code: (err && err.code) || classified.code,
						statusCode: classified.statusCode || 0,
						finalUrl: currentUrl,
						causeName: err && (err.name || err.code)
					});
				}
				const status = typeof res.status === "number" ? res.status : 0;
				if (status === 400) {
					// ZK v2.8.1: 400 forensics — exactly what went out
					// (host/path, cookie key NAMES, header NAMES; never
					// values) so a live run can diff against legacy.
					const cookieKeys = headers.Cookie
						? headers.Cookie.split(";").map((p) => p.split("=")[0].trim()).filter(Boolean).join(",")
						: "(none)";
					diag(
						`http 400 host=${host || "?"} path=${pathnameOf(currentUrl)} method=${method} ` +
						`cookieKeys=${cookieKeys} headerNames=${Object.keys(headers).map((k) => k.toLowerCase()).join(",")}`
					);
				}
				if (session && session.jar) {
					const setCookies = extractSetCookies(res.headers);
					for (const sc of setCookies) session.jar.setCookieHeader(sc, currentUrl);
					if (setCookies.length && typeof session.syncIdentityFromJar === "function") {
						session.syncIdentityFromJar();
					}
				}
				const location = res.headers && typeof res.headers.get === "function"
					? res.headers.get("location")
					: (res.headers && (res.headers.location || res.headers.Location));
				const isRedirect = [301, 302, 303, 307, 308].includes(status) && location;
				if (isRedirect && followRedirects) {
					// drain the body so the connection can be reused
					try {
						if (typeof res.text === "function") await res.text();
					} catch (_) { /* ignore drain failures */ }
					redirects += 1;
					if (redirects > maxRedirects) {
						throw new HttpError(`Too many redirects (>${maxRedirects})`, {
							zkErrorClass: "network",
							code: "TOO_MANY_REDIRECTS",
							statusCode: status,
							finalUrl: currentUrl,
							headerNames: headerNamesOf(res.headers)
						});
					}
					currentUrl = new URL(location, currentUrl).toString();
					if (status === 303 || ((status === 301 || status === 302) && method === "POST")) {
						method = "GET";
						body = undefined;
						delete baseHeaders["Content-Type"];
						delete baseHeaders["content-type"];
					}
					continue;
				}
				let text = "";
				if (typeof res.text === "function") text = await res.text();
				else if (typeof res.body === "string") text = res.body;
				else if (Buffer.isBuffer(res.body)) text = res.body.toString("utf8");
				else if (res.body != null) text = String(res.body);
				let parsedCache;
				let parsedDone = false;
				return {
					status,
					statusCode: status,
					ok: status >= 200 && status < 300,
					headers: res.headers,
					body: text,
					text,
					finalUrl: currentUrl,
					url: currentUrl,
					json() {
						if (!parsedDone) {
							parsedCache = parseFacebookJson(text);
							parsedDone = true;
						}
						return parsedCache;
					}
				};
			}
		} finally {
			if (timer) clearTimeout(timer);
		}
	}

	function get(url, opts = {}) {
		return request({ ...opts, url, method: "GET" });
	}

	function post(url, optsOrForm = {}) {
		const opts = optsOrForm && typeof optsOrForm === "object" && ("form" in optsOrForm || "json" in optsOrForm || "multipart" in optsOrForm || "headers" in optsOrForm || "body" in optsOrForm)
			? optsOrForm
			: { form: optsOrForm };
		return request({ ...opts, url, method: "POST" });
	}

	function postForm(url, form, opts = {}) {
		return request({ ...opts, url, method: "POST", form });
	}

	function postMultipart(url, multipart, opts = {}) {
		return request({ ...opts, url, method: "POST", multipart });
	}

	return {
		request, get, post, postForm, postMultipart, session,
		// v3.1.1: warm the pooled connection for a host
		// (upload host before a media send).
		warmHost: (url) => warmHttpHost(url),
		// helpers also exposed on the client for sibling ZK modules
		buildCommonForm: (extra) => buildCommonForm(session, extra),
		parseFacebookJson,
		computeJazoest,
		HttpError
	};
}

module.exports = {
	createHttpClient,
	buildCommonForm,
	computeJazoest,
	parseFacebookJson,
	extractSetCookies,
	nodeTransport,
	serializeMultipart,
	warmHttpHost,
	keepAliveAgentFor,
	HttpError
};
