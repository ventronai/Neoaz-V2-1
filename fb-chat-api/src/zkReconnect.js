"use strict";

/**
 * FCA ZK hardening — MQTT reconnect controller (by ZK Zihad)
 *
 * Replaces the old "on error: end() + immediately recurse" behaviour,
 * which could spin in a tight crash/reconnect loop on any transient
 * network problem and hammer Facebook (checkpoint risk).
 *
 * Policy:
 *   - exponential backoff: 5s, 10s, 20s, 40s, 60s, 60s (±30% jitter)
 *     (v2.9.90: 5s base, 60s cap)
 *   - reconnect-storm spacing: >= 3 schedules inside 60s (the
 *     ws-close "Bye" loop shape) push the next attempt to at
 *     least 60s out, whatever the ladder says
 *   - at most ONE pending reconnect timer, ever (schedule() is a no-op
 *     while a timer is already pending)
 *   - after `maxAttempts` consecutive failures — or immediately on an
 *     auth/checkpoint class error — the session is treated as DEAD:
 *     reconnect probes slow to one attempt every `deadDelayMs` (30 min)
 *     and `onDead` fires once per dead episode so the caller can notify
 *     admins a single time instead of spamming
 *   - a successful connect calls reset(): attempts cleared, dead cleared
 *   - stop() (user called stopListening) cancels everything and blocks
 *     further scheduling until resume()
 *
 * Timers and randomness are injectable so the policy is unit-testable
 * with mocks (no real Facebook connection needed).
 */

const DEFAULTS = Object.freeze({
  // v3.0.0: gentler ladder 10s -> 120s cap; storm = >= 2
  // schedules inside 120s, spaced at least 120s out.
  baseDelayMs: 10000,
  factor: 2,
  maxDelayMs: 120000, // 120s cap (v3.0.0)
  stormWindowMs: 120000,
  stormMinDelayMs: 120000,
  stormThreshold: 2,
  jitterRatio: 0.3,
  maxAttempts: 8,
  deadDelayMs: 30 * 60 * 1000 // 30 minutes between session-dead probes
});

function createReconnectController(options = {}) {
  const opts = { ...DEFAULTS, ...options };
  const setTimeoutFn = options.setTimeoutFn || setTimeout;
  const clearTimeoutFn = options.clearTimeoutFn || clearTimeout;
  const random = options.random || Math.random;
  const now = typeof options.now === "function" ? options.now : Date.now;
  const onSchedule = typeof options.onSchedule === "function" ? options.onSchedule : null;
  const onDead = typeof options.onDead === "function" ? options.onDead : null;

  let attempts = 0; // consecutive failures since last successful connect
  let timer = null; // the single pending reconnect timer (or null)
  let dead = false; // session-dead mode (long-interval probes)
  let deadNotified = false; // onDead already fired for this episode
  let stopped = false; // stopListening() was called
  let lastDelayMs = null;
  let lastErrorClass = null;
  const scheduleTimestamps = []; // recent schedule() times, for storm spacing

  function computeDelay(attempt) {
    const raw = Math.min(opts.maxDelayMs, opts.baseDelayMs * Math.pow(opts.factor, Math.max(0, attempt)));
    const jittered = raw * (1 - opts.jitterRatio + random() * opts.jitterRatio * 2);
    return Math.round(Math.max(0, jittered));
  }

  function enterDead(errorClass) {
    dead = true;
    if (!deadNotified) {
      deadNotified = true;
      if (onDead) {
        try {
          onDead({ errorClass: errorClass || lastErrorClass, attempts });
        } catch (_) {
          // a notification callback must never break reconnect handling
        }
      }
    }
  }

  /**
   * Schedule `fn` to run after the next backoff delay.
   * errorClass: classified error class that caused this failure
   * ("auth"/"checkpoint" jump straight to session-dead probes).
   * Returns { scheduled, delayMs, attempt, dead }.
   */
  function schedule(fn, errorClass) {
    if (stopped) return { scheduled: false, reason: "stopped", delayMs: null, attempt: attempts, dead };
    if (timer !== null) return { scheduled: false, reason: "timer-pending", delayMs: lastDelayMs, attempt: attempts, dead };
    if (typeof fn !== "function") return { scheduled: false, reason: "no-fn", delayMs: null, attempt: attempts, dead };

    lastErrorClass = errorClass || lastErrorClass;
    attempts += 1;

    if (errorClass === "auth" || errorClass === "checkpoint" || attempts > opts.maxAttempts) {
      enterDead(errorClass);
    }

    let delayMs = dead ? opts.deadDelayMs : computeDelay(attempts - 1);
    // v2.9.90 storm spacing: rapid-fire schedules mean the
    // gateway is closing every generation — space the next
    // attempt at least stormMinDelayMs out.
    const t = now();
    while (scheduleTimestamps.length && t - scheduleTimestamps[0] >= opts.stormWindowMs)
      scheduleTimestamps.shift();
    scheduleTimestamps.push(t);
    if (!dead && scheduleTimestamps.length >= opts.stormThreshold)
      delayMs = Math.max(delayMs, opts.stormMinDelayMs);
    lastDelayMs = delayMs;

    timer = setTimeoutFn(() => {
      timer = null;
      if (stopped) return;
      try {
        fn();
      } catch (_) {
        // reconnect attempt threw synchronously — treat as another failure
        schedule(fn, lastErrorClass);
      }
    }, delayMs);
    // Do not keep the process alive just for a reconnect probe.
    if (timer && typeof timer.unref === "function") timer.unref();

    if (onSchedule) {
      try {
        onSchedule({ delayMs, attempt: attempts, dead, errorClass: lastErrorClass });
      } catch (_) {}
    }
    return { scheduled: true, delayMs, attempt: attempts, dead };
  }

  function cancel() {
    if (timer !== null) {
      try {
        clearTimeoutFn(timer);
      } catch (_) {}
      timer = null;
    }
  }

  /** Successful connect: clear failure history and leave dead mode. */
  function reset() {
    cancel();
    scheduleTimestamps.length = 0;
    attempts = 0;
    dead = false;
    deadNotified = false;
    lastDelayMs = null;
    lastErrorClass = null;
  }

  /** stopListening(): no reconnects until resume(). */
  function stop() {
    stopped = true;
    cancel();
  }

  function resume() {
    stopped = false;
  }

  function getState() {
    return {
      attempts,
      dead,
      deadNotified,
      stopped,
      timerPending: timer !== null,
      lastDelayMs,
      lastErrorClass,
      maxAttempts: opts.maxAttempts,
      deadDelayMs: opts.deadDelayMs,
      baseDelayMs: opts.baseDelayMs,
      maxDelayMs: opts.maxDelayMs,
      stormWindowMs: opts.stormWindowMs,
      stormMinDelayMs: opts.stormMinDelayMs,
      stormThreshold: opts.stormThreshold
    };
  }

  return { schedule, cancel, reset, stop, resume, getState, computeDelay };
}

module.exports = { createReconnectController, RECONNECT_DEFAULTS: DEFAULTS };
