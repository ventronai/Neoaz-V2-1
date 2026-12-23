"use strict";

/**
 * ZK Bot — anti-suspension pacing helpers (by ZK Zihad).
 *
 * Live context (2026-12-18): Facebook killed the bot session
 * mid-run (login_blocked, checkpoint on the credential path) after
 * several deploys/logins in one evening from a datacenter IP.
 * Nothing in code can guarantee an account is never suspended —
 * account age/trust and IP reputation dominate — but the bot can
 * stop behaving like a flag trigger:
 *
 *   - replies carry a small random human-like delay instead of
 *     firing in the same millisecond every time
 *   - the scheduled MQTT listener restart runs every 24 hours
 *     instead of hourly (each restart is a fresh getSeqId probe
 *     against Facebook)
 *
 * Speed rework (v2.9.9): the user asked for SPEED first. The
 * default jitter dropped from 200-800ms to 0-150ms, and fast
 * local commands (uptime, prefix, help, ping, tid, uid,
 * admin/owner commands, calc, joke, quote, fact-local) skip the
 * jitter entirely so they reply in ~1s. The handler marks the
 * running command through an AsyncLocalStorage context
 * (runWithCommand), so concurrent commands in different threads
 * never leak each other's pacing. The ⏳ progress reaction for
 * slow commands also fires from the handler the moment the
 * command is accepted (see SLOW_COMMANDS / isSlowCommand).
 *
 * Config (all optional, defaults in code — config.json does not
 * need editing):
 *   config.antiSuspend.humanDelay     false disables the jitter
 *   config.antiSuspend.jitterMinMs    jitter floor override (ms)
 *   config.antiSuspend.jitterMaxMs    jitter ceiling override (ms)
 *   config.antiSuspend.fastCommands   extra command names that
 *                                     skip the jitter entirely
 *   config.antiSuspend.mqttRestartMs  explicit MQTT restart
 *                                     interval override (ms)
 */

const { AsyncLocalStorage } = require("async_hooks");

const HUMAN_JITTER_MIN_MS = 0;
const HUMAN_JITTER_MAX_MS = 150;
const MQTT_RESTART_FLOOR_MS = 24 * 60 * 60 * 1000; // v3.4.4: 24 hours — a healthy listener needs no scheduled restart; each one is a getSeqID probe + reconnect
const MQTT_RESTART_MIN_OVERRIDE_MS = 30 * 60 * 1000; // sanity floor for explicit override

// Fast local commands: answered from memory/config, no network
// wait. Jitter on these only makes the bot feel broken, so they
// skip it entirely (v2.9.9 speed rework).
const FAST_COMMANDS = new Set([
	"uptime", "prefix", "help", "ping", "tid", "uid",
	"admin", "owner", "calc", "joke", "quote", "fact",
	"adminonly", "restart", "eval", "shell", "cmd", "pending",
	"guard", "noprefix", "setprefix", "threadinfo",
	"userinfo", "msgcount", "rank", "top", "balance", "daily",
	"wl", "unsend"
]);

// Slow commands: network/download work that can take seconds.
// The handler fires the ⏳ reaction for these the moment the
// command is accepted, so the user sees progress instantly
// instead of waiting for the command's own feedback wiring.
const SLOW_COMMANDS = new Set([
	"sing", "song", "mp3", "video", "ytv", "mp4", "vid", "ytb",
	"music", "weather", "define", "currency", "lyrics", "songinfo",
	"pinterest", "tiktok", "translate", "gpt", "meme",
	"wallpaper", "qr", "emojimix",
	"hubble", "moon", "texttoimage", "appstore", "emojimean",
	"namaz", "quran", "image", "imagine"
]);

const commandContext = new AsyncLocalStorage();

/**
 * Run `fn` with `commandName` as the pacing context. The handler
 * wraps command.onStart/onReply in this so humanJitterMs() knows
 * which command is replying, even with concurrent commands.
 */
function runWithCommand(commandName, fn) {
	return commandContext.run({ commandName: String(commandName || "").toLowerCase() }, fn);
}

/** Command name of the current pacing context, or null. */
function currentCommand() {
	const store = commandContext.getStore();
	return store && store.commandName ? store.commandName : null;
}

function antiSuspendConfig(config) {
	const cfg = config && typeof config === "object" ? config.antiSuspend : null;
	return cfg && typeof cfg === "object" ? cfg : {};
}

/** Human-like reply jitter is ON unless explicitly disabled. */
function isHumanDelayEnabled(config) {
	return antiSuspendConfig(config).humanDelay !== false;
}

function isFastCommand(commandName, config) {
	const name = String(commandName || "").toLowerCase();
	if (!name)
		return false;
	if (FAST_COMMANDS.has(name))
		return true;
	const extra = antiSuspendConfig(config).fastCommands;
	return Array.isArray(extra) && extra.some((c) => String(c).toLowerCase() === name);
}

function isSlowCommand(commandName) {
	return SLOW_COMMANDS.has(String(commandName || "").toLowerCase());
}

/**
 * Random jitter in [0, 150] ms by default (config-overridable).
 * Returns 0 when human delay is disabled, and 0 for fast local
 * commands so they reply immediately. `commandName` may be passed
 * explicitly; otherwise the AsyncLocalStorage context set by the
 * handler (runWithCommand) is used. `randomFn` is injectable for
 * tests.
 */
function humanJitterMs(config, randomFn, commandName) {
	if (!isHumanDelayEnabled(config))
		return 0;
	const name = commandName !== undefined ? commandName : currentCommand();
	if (isFastCommand(name, config))
		return 0;
	const cfg = antiSuspendConfig(config);
	const minCfg = Number(cfg.jitterMinMs);
	const maxCfg = Number(cfg.jitterMaxMs);
	const min = Number.isFinite(minCfg) && minCfg >= 0 ? minCfg : HUMAN_JITTER_MIN_MS;
	const max = Number.isFinite(maxCfg) && maxCfg >= min ? maxCfg : HUMAN_JITTER_MAX_MS;
	const rand = typeof randomFn === "function" ? randomFn : Math.random;
	const span = max - min;
	const value = min + Math.floor(rand() * (span + 1));
	return Math.min(max, Math.max(min, value));
}

/**
 * Effective scheduled MQTT restart interval.
 *
 * The shipped config carries restartListenMqtt.timeRestart =
 * 3600000 (1h). Hourly stop/start cycles mean an hourly getSeqId
 * probe against Facebook for no benefit — the listener recovers
 * from real disconnects on its own. Like the autoUptime 300s
 * floor (v2.3.7), the legacy value is floored at 6h; an explicit
 * config.antiSuspend.mqttRestartMs override is honoured as-is
 * (with a 30-minute sanity floor).
 *
 * Returns { intervalMs, floored, configuredMs }.
 */
function effectiveMqttRestartMs(config) {
	const cfg = config && typeof config === "object" ? config : {};
	const override = Number(antiSuspendConfig(cfg).mqttRestartMs);
	if (Number.isFinite(override) && override > 0) {
		return {
			intervalMs: Math.max(override, MQTT_RESTART_MIN_OVERRIDE_MS),
			floored: override < MQTT_RESTART_MIN_OVERRIDE_MS,
			configuredMs: override
		};
	}
	const legacy = Number(cfg.restartListenMqtt && cfg.restartListenMqtt.timeRestart);
	const configuredMs = Number.isFinite(legacy) && legacy > 0 ? legacy : null;
	if (configuredMs === null)
		return { intervalMs: MQTT_RESTART_FLOOR_MS, floored: false, configuredMs: null };
	return {
		intervalMs: Math.max(configuredMs, MQTT_RESTART_FLOOR_MS),
		floored: configuredMs < MQTT_RESTART_FLOOR_MS,
		configuredMs
	};
}

module.exports = {
	isHumanDelayEnabled,
	humanJitterMs,
	effectiveMqttRestartMs,
	runWithCommand,
	currentCommand,
	isFastCommand,
	isSlowCommand,
	FAST_COMMANDS,
	SLOW_COMMANDS,
	HUMAN_JITTER_MIN_MS,
	HUMAN_JITTER_MAX_MS,
	MQTT_RESTART_FLOOR_MS,
	MQTT_RESTART_MIN_OVERRIDE_MS
};
