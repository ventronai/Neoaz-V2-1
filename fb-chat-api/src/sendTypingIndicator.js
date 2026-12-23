"use strict";

const utils = require("../utils");
const log = require("npmlog");
const { classifyError, formatErrorForLog } = require("./zkErrors");

// FCA ZK hardening: typing indicators are cosmetic. This module must
// NEVER throw synchronously and must invoke the caller's callback
// exactly once, so a typing failure can never break a command.
// The public surface is unchanged: sendTypingIndicator(threadID,
// callback, isGroup) -> end(cb).

module.exports = function (defaultFuncs, api, ctx) {
	function makeTypingIndicator(typ, threadID, callback, isGroup) {
		let called = false;
		const done = function (err) {
			if (called) return;
			called = true;
			try {
				callback(err);
			} catch (_) {
				// caller's callback threw — typing must not crash the bot
			}
		};

		const form = {
			typ: +typ,
			to: "",
			source: "mercury-chat",
			thread: threadID
		};

		const postTyping = function () {
			try {
				defaultFuncs
					.post("https://www.facebook.com/ajax/messaging/typ.php", ctx.jar, form)
					.then(utils.parseAndCheckLogin(ctx, defaultFuncs))
					.then(function (resData) {
						if (resData && resData.error) {
							throw resData;
						}
						return done();
					})
					.catch(function (err) {
						const classified = classifyError(err);
						log.error("sendTypingIndicator", formatErrorForLog(err));
						if (classified.class === "auth" || classified.class === "checkpoint") {
							ctx.loggedIn = false;
						}
						return done(err);
					});
			} catch (err) {
				log.error("sendTypingIndicator", formatErrorForLog(err));
				return done(err);
			}
		};

		try {
			// Check if thread is a single person chat or a group chat
			// More info on this is in api.sendMessage
			if (utils.getType(isGroup) == "Boolean") {
				if (!isGroup) {
					form.to = threadID;
				}
				postTyping();
			} else if (api && typeof api.getUserInfo === "function") {
				api.getUserInfo(threadID, function (err, res) {
					try {
						if (err) {
							return done(err);
						}
						// If id is single person chat
						if (res && Object.keys(res).length > 0) {
							form.to = threadID;
						}
						postTyping();
					} catch (e) {
						return done(e);
					}
				});
			} else {
				// No way to tell single/group — still try; typing is best-effort
				postTyping();
			}
		} catch (err) {
			log.error("sendTypingIndicator", formatErrorForLog(err));
			return done(err);
		}
	}

	function normalizeCallback(cb) {
		if (
			utils.getType(cb) !== "Function" &&
			utils.getType(cb) !== "AsyncFunction"
		) {
			if (cb) {
				log.warn(
					"sendTypingIndicator",
					"callback is not a function - ignoring."
				);
			}
			return () => { };
		}
		return cb;
	}

	return function sendTypingIndicator(threadID, callback, isGroup) {
		callback = normalizeCallback(callback);

		try {
			makeTypingIndicator(true, threadID, callback, isGroup);
		} catch (err) {
			// makeTypingIndicator already guards itself; this is belt & braces
			log.error("sendTypingIndicator", formatErrorForLog(err));
			try {
				callback(err);
			} catch (_) {}
		}

		return function end(cb) {
			cb = normalizeCallback(cb);
			try {
				makeTypingIndicator(false, threadID, cb, isGroup);
			} catch (err) {
				log.error("sendTypingIndicator", formatErrorForLog(err));
				try {
					cb(err);
				} catch (_) {}
			}
		};
	};
};
