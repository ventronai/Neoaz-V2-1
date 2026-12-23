"use strict";

/**
 * ZK Bot — one consistent browser fingerprint (by ZK Zihad).
 *
 * v2.9.28 anti-suspension hardening. Evidence from the
 * 2026-12-18/19 checkpoint chain: Facebook flags sessions
 * whose requests do not look like one stable browser —
 * datacenter IP + frequent logins + fingerprint mismatch are
 * the triggers we can actually influence. Before this module
 * the bot sent THREE different User-Agents depending on the
 * path: an Android Chrome 120 string from config.json (nx
 * engine + cookie pre-checks), a desktop Chrome 131 string
 * inside FCA ZK, and assorted fallbacks. No real browser
 * changes UA between requests of one session.
 *
 * Rule from now on: every Facebook-facing request in every
 * engine carries ZK_USER_AGENT — one current desktop Chrome
 * string — plus en-US language headers. No UA rotation, ever:
 * rotation is itself a bot signal. The string is a plain
 * desktop Chrome UA (what Chrome on Windows sends); bump the
 * Chrome major version here only, in one place, when it gets
 * stale — every consumer reads from this module or mirrors
 * the exact string (fca-zk/session.js keeps its own copy for
 * standalone use; tests assert the copies stay identical).
 *
 * Honest limit: a consistent fingerprint lowers one flag
 * trigger. It cannot make a datacenter IP look residential,
 * and it cannot guarantee the account is never checkpointed
 * or suspended.
 */

const ZK_USER_AGENT =
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
	"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

// Facebook locale for the session profile. The bot UI language
// is English; the account cookie was exported with an en_US
// profile, so en-US headers keep the session self-consistent.
const ZK_LOCALE = "en_US";
const ZK_ACCEPT_LANGUAGE = "en-US,en;q=0.9";

/** Headers every Facebook-facing HTTP request should carry. */
function zkFingerprintHeaders() {
	return {
		"User-Agent": ZK_USER_AGENT,
		"Accept-Language": ZK_ACCEPT_LANGUAGE
	};
}

/**
 * Force the canonical UA into an engine options object.
 * Returns a shallow copy; a divergent incoming UA is replaced
 * (never rotated, never merged).
 */
function withZkUserAgent(options) {
	const out = { ...(options && typeof options === "object" ? options : {}) };
	out.userAgent = ZK_USER_AGENT;
	return out;
}

module.exports = {
	ZK_USER_AGENT,
	ZK_LOCALE,
	ZK_ACCEPT_LANGUAGE,
	zkFingerprintHeaders,
	withZkUserAgent
};
