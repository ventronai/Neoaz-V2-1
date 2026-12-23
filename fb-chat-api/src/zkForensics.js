"use strict";

/**
 * FCA ZK — login/probe forensics (by ZK Zihad, v2.3.5)
 *
 * Live evidence this addresses (Render, v2.3.4, after the user approved
 * the Facebook login alert): the getSeqId probe still failed with
 * httpStatus=0 / dtsgFound=no, and credential POSTs returned HTTP 400
 * at /login/ with checkpoint=no 2fa=no loginError=no. The v2.3.4
 * marker lines could not say WHY: httpStatus=0 hid whether the probe
 * request itself threw (and with what error), and a bare 400 could be
 * a checkpoint interstitial, a generic login rejection, or a
 * missing/invalid-field rejection.
 *
 * This module extracts only safe, structural signals from a Facebook
 * response — status, final pathname, a sanitised <title>, and
 * presence flags for known phrases/markers — so the logs can name the
 * exact failure. SECURITY: no response bodies, no cookie/token
 * values, no query strings are ever returned or logged. Titles are
 * scrubbed of anything token-like (long opaque strings, emails,
 * URLs, digit runs) before they can reach a log line.
 */

const { scrubString } = require("../../logger/zkSanitize.js");
const zkErrors = require("./zkErrors.js");

const MAX_TITLE = 80;

function yesNo(value) {
	return value ? "yes" : "no";
}

function pathnameOf(url) {
	try {
		return new URL(String(url || "")).pathname || "/";
	}
	catch {
		return "/";
	}
}

function decodeBasicEntities(text) {
	return String(text || "")
		.replace(/&amp;/gi, "&")
		.replace(/&lt;/gi, "<")
		.replace(/&gt;/gi, ">")
		.replace(/&quot;/gi, '"')
		.replace(/&#0?39;|&apos;/gi, "'")
		.replace(/&nbsp;/gi, " ");
}

/**
 * Sanitise a page <title> for logging: strip markup, URLs, emails and
 * anything token-like (long opaque runs, long digit runs), collapse
 * whitespace, cap length. Titles like "Log in to Facebook" or
 * "Checkpoint" survive; session tokens never do.
 */
function sanitizeTitle(rawTitle) {
	if (typeof rawTitle !== "string") return "";
	let title = decodeBasicEntities(rawTitle.replace(/<[^>]*>/g, " "));
	title = scrubString(title);
	title = title
		.replace(/https?:\/\/\S+/gi, "[url]")
		.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[email]")
		// opaque token-like runs (base64/hex/session ids)
		.replace(/\b[A-Za-z0-9_\-+/=]{20,}\b/g, "[token]")
		.replace(/\b\d{7,}\b/g, "[number]")
		.replace(/["\r\n\t]+/g, " ")
		.replace(/\s+/g, " ")
		.trim();
	if (title.length > MAX_TITLE) title = title.slice(0, MAX_TITLE).trim() + "…";
	return title;
}

function extractTitle(html) {
	const match = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(String(html || ""));
	return match ? sanitizeTitle(match[1]) : "";
}

/**
 * Presence flags for the phrases that distinguish Facebook login
 * outcomes. Matching is case-insensitive over the raw HTML; only the
 * booleans ever leave this function.
 */
function collectPhraseFlags(html) {
	const text = String(html || "").toLowerCase();
	const has = (...phrases) => phrases.some((p) => text.includes(p));
	return {
		checkpoint: has(
			"checkpoint", "checkpoint_title", "security check",
			"account has been locked", "account locked", "account suspended",
			"account disabled", "account restricted", "unusual activity",
			"manual review", "account review", "blocked the login",
			"login blocked", "please login and check"
		),
		confirmIdentity: has(
			"confirm your identity", "verify your identity",
			"confirm it's you", "confirm it is you", "confirm your account",
			"we need to confirm", "identity confirmation",
			"confirm that this is your account"
		),
		loginApprovals: has(
			"approvals_code", "login approval", "enter login code",
			"two-factor", "two factor", "authentication app",
			"security code", "enter the code", "login code"
		),
		incorrect: has(
			"incorrect", "wrong password", "invalid username or password",
			"password you entered", "old password", "you used an old password",
			"isn't connected", "is not connected", "no account found",
			"couldn't find your account", "could not find your account",
			"forgot_password_uri", "m_login_notice", "facebook_login_pw_error",
			"m_lara_first_password_failure"
		),
		tryAgain: has(
			"try again", "something went wrong", "temporarily unavailable",
			"unable to process", "an error occurred", "error occurred",
			"please try again later"
		),
		rateLimit: has(
			"rate limit", "rate-limit", "too many", "temporarily blocked",
			"blocked from logging in", "try again later",
			"you have been blocked", "action blocked"
		),
		suspicious: has(
			"suspicious", "unusual login", "unrecognized login",
			"login attempt blocked", "automated", "security reasons",
			"we noticed unusual", "was this you", "this was me"
		),
		missingField: has(
			"field is required", "required field", "please fill",
			"fill in all", "fill out all", "missing parameter",
			"parameter is required", "invalid parameter", "request is invalid",
			"invalid request", "bad request", "malformed",
			"enter your email", "enter your password", "both fields",
			"is required", "please enter"
		)
	};
}

const DTSG_PRESENT = /DTSGInitData|DTSGInitialData|name=["']fb_dtsg["']|"fb_dtsg"\s*:/;

/**
 * Structural page markers for the homepage/probe path: is this the
 * logged-in home, the login form, or a checkpoint interstitial — and
 * did the page carry an fb_dtsg token (presence only, never value)?
 */
function collectPageMarkers(html) {
	const body = String(html || "");
	const text = body.toLowerCase();
	const flags = collectPhraseFlags(body);
	const loginForm =
		/id=["']login_form["']/i.test(body) ||
		/<form[^>]+action=["'][^"']*\/login\//i.test(body) ||
		(/name=["']pass["']/i.test(body) && /name=["']email["']/i.test(body));
	const loggedInMarkers =
		/"USER_ID"\s*:\s*"[1-9]\d*"/.test(body) ||
		/CurrentUserInitialData/.test(body) ||
		text.includes("log out") ||
		text.includes("/logout") ||
		text.includes("notifications");
	// ZK v2.8.4: strong logged-in evidence — identity payloads only
	// a real logged-in page carries. The weak loggedInMarkers above
	// ("notifications", "log out") also appear on interstitials.
	const strongLoggedIn =
		/"USER_ID"\s*:\s*"[1-9]\d*"/.test(body) ||
		/CurrentUserInitialData/.test(body);
	// ZK v2.8.4: strong checkpoint evidence. The bare substring
	// "checkpoint" (flags.checkpoint) appears inside ordinary
	// logged-in home HTML script data, so it must never decide a
	// checkpoint verdict alone — live v2.8.3 classified a session
	// the former nx engine logged in with as checkpoint (markers=
	// loggedIn+checkpoint, title="Facebook") and never extracted
	// fb_dtsg. Strong evidence = identity-confirmation content, a
	// checkpoint form/title, or an account-locked/suspended notice.
	const title = extractTitle(body);
	const checkpointStrong =
		flags.confirmIdentity ||
		/<form[^>]+action=["'][^"']*\/checkpoint\//i.test(body) ||
		/id=["']checkpoint/i.test(body) ||
		/name=["']checkpoint/i.test(body) ||
		/checkpoint|confirm your identity|security check/i.test(title) ||
		text.includes("account has been locked") ||
		text.includes("account locked") ||
		text.includes("account suspended") ||
		text.includes("account disabled") ||
		text.includes("we need to confirm");
	return {
		...flags,
		loginForm,
		loggedInMarkers,
		strongLoggedIn,
		checkpointStrong,
		dtsgFound: DTSG_PRESENT.test(body),
		title
	};
}

/**
 * Safe one-line summary of a thrown request error: class, status,
 * error name/code and a scrubbed short message. This is what turns
 * "httpStatus=0" into an actual reason (DNS, TLS, timeout, HTTP 4xx…).
 */
function summarizeError(err) {
	if (!err) return { errorClass: "unknown", status: 0, errorName: "", errorMessage: "" };
	const classified = zkErrors.classifyError(err);
	const status =
		(typeof err.statusCode === "number" && err.statusCode) ||
		(typeof err.status === "number" && err.status) ||
		(err.response && typeof err.response.status === "number" && err.response.status) ||
		(err.res && typeof err.res.statusCode === "number" && err.res.statusCode) ||
		classified.statusCode ||
		0;
	const errorName = scrubString(String((err && (err.name || err.code)) || "")).slice(0, 40);
	const rawMessage = String((err && (err.error || err.message)) || "");
	const errorMessage = scrubString(zkErrors.redactSecrets(rawMessage))
		.replace(/https?:\/\/\S+/gi, "[url]")
		.replace(/\s+/g, " ")
		.trim()
		.slice(0, 120);
	return { errorClass: classified.class, status, errorName, errorMessage };
}

/**
 * Homepage-fetch diagnostic line (legacy engine login path):
 *   [ZK Probe] homepage status=200 path=/ loginForm=no checkpoint=no
 *   dtsgFound=yes loggedInMarkers=yes title="Facebook"
 * or, when the request threw:
 *   [ZK Probe] homepage status=0 path=/ errorClass=network
 *   errorName=FetchError errorMessage="fetch failed" …
 */
function formatHomepageLine({ status = 0, finalUrl = "", html = "", error = null, hasCUser = false } = {}) {
	const markers = collectPageMarkers(html);
	const err = error ? summarizeError(error) : null;
	const parts = [
		`[ZK Probe] homepage status=${err ? err.status : status}`,
		`path=${pathnameOf(finalUrl || "https://www.facebook.com/")}`,
		`loginForm=${yesNo(markers.loginForm)}`,
		`checkpoint=${yesNo(markers.checkpoint || markers.confirmIdentity)}`,
		`dtsgFound=${yesNo(markers.dtsgFound)}`,
		`loggedInMarkers=${yesNo(markers.loggedInMarkers || hasCUser)}`,
		`c_user=${yesNo(hasCUser)}`
	];
	if (err) {
		parts.push(`errorClass=${err.errorClass}`);
		if (err.errorName) parts.push(`errorName=${err.errorName}`);
		if (err.errorMessage) parts.push(`errorMessage="${err.errorMessage}"`);
	}
	if (markers.title) parts.push(`title="${markers.title}"`);
	return parts.join(" ");
}

/**
 * GraphQL probe diagnostic line (getSeqId path). `phase` is "response"
 * (the POST returned) or "error" (the POST threw). Carries the raw
 * HTTP status/final pathname so a probe failure is never a bare
 * httpStatus=0 again.
 */
function formatProbeLine({ phase = "response", status = 0, finalUrl = "", html = "", error = null, dtsgFound = null, seqFound = null, fbCode = null, errorClass = null } = {}) {
	const markers = collectPageMarkers(html);
	const err = error ? summarizeError(error) : null;
	const parts = [
		`[ZK Probe] graphql ${phase} status=${err ? err.status : status}`,
		`path=${pathnameOf(finalUrl || "https://www.facebook.com/api/graphqlbatch/")}`,
		`loginForm=${yesNo(markers.loginForm)}`,
		`checkpoint=${yesNo(markers.checkpoint || markers.confirmIdentity)}`,
		`dtsgFound=${yesNo(dtsgFound != null ? dtsgFound : markers.dtsgFound)}`,
		`loggedInMarkers=${yesNo(markers.loggedInMarkers)}`
	];
	if (seqFound != null) parts.push(`seqFound=${yesNo(seqFound)}`);
	if (fbCode != null) parts.push(`fbCode=${fbCode}`);
	if (errorClass) parts.push(`class=${errorClass}`);
	if (err) {
		parts.push(`errorClass=${err.errorClass}`);
		if (err.errorName) parts.push(`errorName=${err.errorName}`);
		if (err.errorMessage) parts.push(`errorMessage="${err.errorMessage}"`);
	}
	if (markers.title) parts.push(`title="${markers.title}"`);
	return parts.join(" ");
}

module.exports = {
	yesNo,
	pathnameOf,
	sanitizeTitle,
	extractTitle,
	collectPhraseFlags,
	collectPageMarkers,
	summarizeError,
	formatHomepageLine,
	formatProbeLine
};
