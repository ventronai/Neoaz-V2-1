"use strict";

/**
 * ZK Bot — log sanitizer (by ZK Zihad, v2.3.3)
 *
 * Live incident (Render, v2.3.2): the credential-login fallback failed
 * inside request-promise, and the raw RequestError was passed to
 * log.err(). The logger printed the whole error object — including
 * the POST form with the Facebook email and password in plaintext —
 * into the hosting logs.
 *
 * This module is the single choke point that makes log output safe:
 *   - registered secret values (email/password/2FA secret, set via
 *     registerSecrets) are scrubbed wherever they appear, including
 *     URL-encoded forms
 *   - credential-shaped patterns are scrubbed even when the exact
 *     value was never registered (pass=..., encpass=..., cookie
 *     values for c_user/xs/datr/..., access_token=..., fb_dtsg)
 *   - Error objects are reduced to "Name: safe message" plus a few
 *     primitive fields (code/statusCode) — never the request options,
 *     form bodies, headers, or response payloads that HTTP libraries
 *     attach to their errors
 *   - plain objects are shallow-summarised with sensitive keys
 *     redacted and depth/size limits, cycle-safe
 *
 * logger/log.js runs every message and error argument through here,
 * so a future call site that logs a raw error cannot leak secrets.
 */

const REDACTED = "[redacted]";
const MAX_STRING = 500;
const MAX_KEYS = 12;

const registeredSecrets = new Set();

/** Register exact secret values that must never reach the logs. */
function registerSecrets(values) {
	if (!Array.isArray(values)) return;
	for (const value of values) {
		if (typeof value !== "string") continue;
		const v = value.trim();
		if (v.length < 4) continue;
		registeredSecrets.add(v);
		try {
			const encoded = encodeURIComponent(v);
			if (encoded !== v) registeredSecrets.add(encoded);
		}
		catch { /* ignore */ }
	}
}

const COOKIE_VALUE_KEYS = "c_user|xs|datr|fr|sb|pas|fbl_st|wl_cbv|i_user|presence|ps_l|ps_n|dbln|wd|m_pixel_ratio|locale";

function scrubString(input) {
	if (typeof input !== "string") return input;
	let out = input;
	for (const secret of registeredSecrets) {
		if (out.includes(secret))
			out = out.split(secret).join(REDACTED);
	}
	out = out
		// key=value / "key":"value" credential patterns
		.replace(/\b(pass|password|passwd|pwd|encpass|passphrase)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s&,;'"]+)/gi, `$1$2${REDACTED}`)
		.replace(/\b(access_token|fb_dtsg|jazoest|lsd|approvals_code|twoFactorSecretOrCode|2FASecret)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s&,;'"]+)/gi, `$1$2${REDACTED}`)
		// cookie values: c_user=123; xs=abc; ...
		.replace(new RegExp(`\\b(${COOKIE_VALUE_KEYS})=([^;\\s,'"]+)`, "g"), `$1=${REDACTED}`)
		// URL userinfo: https://user:pass@host
		.replace(/(\/\/[^/\s:@]+):([^/\s@]+)@/g, `$1:${REDACTED}@`);
	return out;
}

function scrubEmails(input) {
	if (typeof input !== "string") return input;
	return input.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[email-redacted]");
}

const SENSITIVE_KEY = /pass|pwd|secret|token|cookie|credential|authorization|encpass|fb_dtsg|jazoest|approvals|c_user|datr|fbl_st|wl_cbv|i_user|presence/i;
const COOKIE_KEY_NAME = new RegExp(`^(${COOKIE_VALUE_KEYS})$`);
const DROP_KEY = /^(options|request|response|headers|form|formData|body|data|config|jar|agent|socket)$/i;

function summarizeValue(value, depth, seen) {
	if (value === null || value === undefined) return value;
	if (typeof value === "string") {
		const scrubbed = scrubEmails(scrubString(value));
		return scrubbed.length > MAX_STRING ? scrubbed.slice(0, MAX_STRING) + "…" : scrubbed;
	}
	if (typeof value === "number" || typeof value === "boolean") return value;
	if (typeof value === "function") return "[function]";
	if (depth > 2) return "[object]";
	if (seen.has(value)) return "[circular]";
	seen.add(value);
	if (Array.isArray(value))
		return value.slice(0, 5).map((item) => summarizeValue(item, depth + 1, seen));
	const out = {};
	let count = 0;
	// appstate items look like { key: "xs", value: "..." } — the value
	// is a session cookie and must be redacted even though the field
	// is named "value".
	const nameHint = typeof value.key === "string" ? value.key
		: (typeof value.name === "string" ? value.name : "");
	const valueIsCookie = COOKIE_KEY_NAME.test(nameHint);
	for (const key of Object.keys(value)) {
		if (count >= MAX_KEYS) { out["…"] = "[more keys omitted]"; break; }
		count++;
		if (DROP_KEY.test(key)) { out[key] = "[omitted]"; continue; }
		if (SENSITIVE_KEY.test(key)) { out[key] = REDACTED; continue; }
		if (key === "value" && valueIsCookie) { out[key] = REDACTED; continue; }
		try {
			out[key] = summarizeValue(value[key], depth + 1, seen);
		}
		catch {
			out[key] = "[unreadable]";
		}
	}
	return out;
}

/**
 * Reduce any log argument to a safe printable value.
 * Errors become "Name: safe message" (+ primitive code fields).
 */
function sanitizeForLog(value) {
	if (value === null || value === undefined) return value;
	if (typeof value === "string") return scrubString(value);
	if (value instanceof Error) {
		const name = value.name || "Error";
		const message = scrubEmails(scrubString(String(value.message || "")));
		let line = `${name}: ${message}`.slice(0, MAX_STRING);
		const extras = [];
		for (const field of ["code", "statusCode", "errno", "syscall"]) {
			const v = value[field];
			if (typeof v === "string" || typeof v === "number")
				extras.push(`${field}=${scrubString(String(v))}`);
		}
		if (extras.length) line += ` (${extras.join(", ")})`;
		return line;
	}
	if (typeof value === "object") {
		try {
			return JSON.stringify(summarizeValue(value, 0, new Set()), null, 2);
		}
		catch {
			return "[object omitted]";
		}
	}
	return value;
}

/** Safe one-line message for an error (never includes request data). */
function safeErrorMessage(err) {
	if (!err) return "unknown error";
	if (err instanceof Error) return sanitizeForLog(err);
	if (typeof err === "object") {
		const msg = typeof err.message === "string" ? err.message : "";
		const name = typeof err.name === "string" ? err.name : "Error";
		return `${name}: ${scrubEmails(scrubString(msg))}`.slice(0, MAX_STRING);
	}
	return scrubEmails(scrubString(String(err))).slice(0, MAX_STRING);
}

module.exports = {
	registerSecrets,
	scrubString,
	sanitizeForLog,
	safeErrorMessage,
	REDACTED
};
