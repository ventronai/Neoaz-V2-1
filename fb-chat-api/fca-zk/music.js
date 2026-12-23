"use strict";

/**
 * FCA ZK — music search + preview audio (original code
 * by ZK Zihad)
 *
 * v3.1.1 (ZK Zihad, 2026-12-21 18:32 +06: "bad dey
 * native gula lage nah ekhon music speed barao
 * taratari 1s,2s audio dey"): the native music-sticker
 * chase is DROPPED. _music is audio-only and fast:
 *   - searchMusic: iTunes direct (1.5s cap, one fast
 *     retry, 30min result cache, in-flight dedupe) over
 *     a keep-alive undici Agent warmed at boot. No FB
 *     picker routes, no IG catalog, no EAAD token route,
 *     no XMA send — the whole native-id machinery was
 *     removed with the sticker chase.
 *   - getMusicPreview: the 30s preview bytes, cached on
 *     disk by iTunes trackId (LRU 60 files / 64MB, 7d
 *     TTL, instance-life tmp dir like the sing/video
 *     caches). A repeat track sends from cache — no
 *     search wait, no preview download. While a preview
 *     downloads, the Facebook upload connection warms in
 *     parallel so the TLS handshake overlaps the fetch.
 * Every stage logs [ZK Music] lines; the command's
 * timing line carries searchMs/streamMs/uploadMs/
 * totalMs and winner=cache on a cache hit.
 */

const fs = require("node:fs");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const zkErrors = require("../src/zkErrors");

const ITUNES_URL = "https://itunes.apple.com/search";
// v3.1.1 speed: iTunes direct only. 1.5s cap + one
// retry keeps the worst search inside ~3.2s; the warm
// keep-alive pool answers most searches in 200-500ms.
const ITUNES_TIMEOUT_MS = 1500;
const SEARCH_CACHE_TTL_MS = 30 * 60 * 1000;
const SEARCH_EMPTY_CACHE_TTL_MS = 60 * 1000;
const SEARCH_CACHE_MAX = 100;
// Preview byte cache (v3.1.1): keyed by iTunes trackId,
// disk-backed under the tmp dir (instance-life, like
// the sing/video caches), LRU-capped, 7d TTL by mtime.
const PREVIEW_TIMEOUT_MS = 4000;
const PREVIEW_MAX_BYTES = 8 * 1024 * 1024;
const PREVIEW_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const PREVIEW_CACHE_MAX_FILES = 60;
const PREVIEW_CACHE_MAX_BYTES = 64 * 1024 * 1024;

// v2.9.46: keep-alive fetch for the music hot paths
// (iTunes search, preview downloads). Global fetch
// opens a fresh TLS connection per request when the
// pool is cold; a shared undici Agent with keep-alive
// reuses connections across commands, which is worth
// 100-300ms per call from a datacenter host. Injected
// fetchImpl (tests) always wins; any undici load
// failure falls back to global fetch.
let musicAgent = null;
let musicFetch = null;
function getMusicFetch(fetchImpl) {
  if (fetchImpl) return fetchImpl;
  if (musicFetch) return musicFetch;
  try {
    const undici = require("undici");
    musicAgent = new undici.Agent({
      keepAliveTimeout: 30000,
      keepAliveMaxTimeout: 60000,
      connections: 8
    });
    musicFetch = (url, init = {}) => undici.fetch(url, { ...init, dispatcher: musicAgent });
  } catch (_) {
    musicFetch = typeof fetch === "function" ? fetch : null;
  }
  return musicFetch;
}

// v2.9.46: boot warm-up — resolve DNS and open TLS
// connections to the iTunes search host and the preview
// CDN host before the first _music arrives, so the
// first command does not pay DNS + handshake.
// Best-effort and fire-and-forget: every failure is
// swallowed and nothing here can delay a send.
const WARM_HOSTS = ["itunes.apple.com", "audio-ssl.itunes.apple.com"];
let warmStarted = false;
function warmMusicConnections(fetchImpl) {
  if (warmStarted) return Promise.resolve(false);
  warmStarted = true;
  const fetchFn = getMusicFetch(fetchImpl);
  const jobs = [];
  try {
    const dns = require("node:dns");
    for (const host of WARM_HOSTS) {
      jobs.push(new Promise((resolve) => dns.lookup(host, () => resolve())));
    }
  } catch (_) { /* DNS warm is best-effort */ }
  if (fetchFn) {
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), 1500) : null;
    if (timer && typeof timer.unref === "function") timer.unref();
    jobs.push(
      Promise.resolve()
        .then(() => fetchFn(`${ITUNES_URL}?term=a&media=music&entity=song&limit=1`, {
          headers: { "User-Agent": "ZKBot/2.9" },
          signal: controller ? controller.signal : undefined
        }))
        .then((res) => (res && typeof res.text === "function" ? res.text() : null))
        .catch(() => null)
        .finally(() => { if (timer) clearTimeout(timer); })
    );
  }
  return Promise.all(jobs).then(() => true).catch(() => false);
}

function dual(promise, callback) {
  if (typeof callback === "function") {
    promise.then((v) => callback(null, v), (e) => callback(e));
  }
  return promise;
}

function classifiedError(err) {
  if (err && typeof err === "object" && !err.zkErrorClass) {
    try {
      err.zkErrorClass = zkErrors.classifyError(err).class;
    } catch (_) {
      /* frozen error object */
    }
  }
  return err;
}

function validationError(message) {
  const err = new Error(message);
  err.zkErrorClass = "validation";
  return err;
}

function isRateLimited(err) {
  if (!err) return false;
  if (err.zkErrorClass === "rate-limit") return true;
  const text = `${err.message || ""} ${err.code || ""} ${err.error || ""}`;
  return /rate.?limit|too many requests|temporarily blocked|RATE_LIMITED/i.test(text) || Number(err.code) === 32;
}

function rateLimitedError(message) {
  const err = new Error(message || "Music search is rate limited — try again shortly");
  err.zkErrorClass = "rate-limit";
  err.code = "RATE_LIMITED";
  return err;
}

function errorText(err) {
  if (!err) return "";
  return String(err.message || err.error || err || "");
}

function isTimeoutError(err) {
  if (!err) return false;
  if (err.code === "ZK_TIMEOUT") return true;
  return /timed out|timeout/i.test(errorText(err));
}

function firstString(raw, keys) {
  for (const key of keys) {
    const value = raw[key];
    // Scalars only — an object value must fall through
    // to the next key instead of stringifying.
    if (value == null || typeof value === "object") continue;
    const text = String(value).trim();
    if (text) return text;
  }
  return "";
}

function imageUrlOf(value) {
  if (!value) return "";
  if (typeof value === "string") return value;
  if (typeof value === "object") return String(value.url || value.uri || "");
  return "";
}

function durationMsOf(raw) {
  const direct = Number(raw.durationMs != null ? raw.durationMs : raw.trackTimeMillis);
  if (Number.isFinite(direct) && direct > 0) return Math.round(direct);
  const seconds = Number(raw.duration);
  if (Number.isFinite(seconds) && seconds > 0) return Math.round(seconds * 1000);
  return 0;
}

/**
 * One track shape for the command layer: iTunes fields
 * (trackId/trackName/artistName/previewUrl) plus the
 * generic spellings other callers may hand in. Native
 * sticker ids are gone (v3.1.1) — a track is a title,
 * an artist, and a 30s preview URL.
 */
function normalizeTrack(raw, source) {
  if (!raw || typeof raw !== "object") return null;
  const title = firstString(raw, ["title", "trackName", "name"]);
  const artist = firstString(raw, ["artist", "artistName"]);
  if (!title && !artist) return null;
  const coverRaw =
    imageUrlOf(raw.coverUrl) ||
    imageUrlOf(raw.artworkUrl600) ||
    imageUrlOf(raw.artworkUrl100) ||
    imageUrlOf(raw.artworkUrl30);
  const trackId = firstString(raw, ["trackId", "id"]);
  return {
    id: trackId,
    trackId,
    title: String(title || "Unknown title"),
    artist: String(artist || "Unknown artist"),
    album: String(raw.album || raw.collectionName || ""),
    durationMs: durationMsOf(raw),
    coverUrl: String(coverRaw || "").replace("100x100bb", "600x600bb"),
    previewUrl: firstString(raw, ["previewUrl", "preview_url", "audioUrl", "audio_url"]),
    url: String(raw.url || raw.trackViewUrl || ""),
    source: source || raw.source || "itunes"
  };
}

function formatDuration(ms) {
  const totalSec = Math.max(0, Math.round(Number(ms || 0) / 1000));
  if (!totalSec) return "";
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

// One-line caption riding on the audio message. No
// "ZK Bot • by ZK Zihad" footer (v2.8.9, ZK Zihad).
function buildMusicCaption(track) {
  const t = normalizeTrack(track, track && track.source) || track || {};
  return `🎵 ${t.title || "Unknown title"} - ${t.artist || "Unknown artist"}`;
}

const buildMusicAudioCaption = buildMusicCaption;

/** Fallback send form: one-line caption + preview audio only. */
function buildMusicFallbackMessage(track) {
  const t = normalizeTrack(track, track && track.source) || {};
  const form = { body: buildMusicCaption(t) };
  if (t.previewUrl) form.attachment = t.previewUrl;
  return form;
}

function withTimeout(promise, ms, label) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      const err = new Error(`${label} timed out after ${ms}ms`);
      err.zkErrorClass = "network";
      err.code = "ZK_TIMEOUT";
      reject(err);
    }, ms);
    if (timer && typeof timer.unref === "function") timer.unref();
    Promise.resolve(promise).then(
      (v) => { clearTimeout(timer); resolve(v); },
      (e) => { clearTimeout(timer); reject(e); }
    );
  });
}

async function searchMusicItunes(query, { limit = 5, fetchImpl, timeoutMs = ITUNES_TIMEOUT_MS } = {}) {
  const fetchFn = getMusicFetch(fetchImpl);
  if (!fetchFn) {
    const err = new Error("fetch is not available for iTunes music search");
    err.zkErrorClass = "network";
    throw err;
  }
  const url = `${ITUNES_URL}?${new URLSearchParams({
    term: String(query || ""),
    media: "music",
    entity: "song",
    limit: String(Math.min(Math.max(Number(limit) || 5, 1), 25))
  }).toString()}`;
  // Hard timeout — a hung iTunes request must never
  // leave _music silent (the abort also frees the
  // socket for the one fast retry).
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  const timer = controller && timeoutMs > 0
    ? setTimeout(() => controller.abort(), timeoutMs)
    : null;
  let res;
  try {
    res = await fetchFn(url, {
      headers: { "User-Agent": "ZKBot/2.8" },
      signal: controller ? controller.signal : undefined
    });
  } catch (err) {
    if (controller && controller.signal.aborted) {
      const timeoutErr = new Error(`iTunes music search timed out after ${timeoutMs}ms`);
      timeoutErr.zkErrorClass = "network";
      timeoutErr.code = "ZK_TIMEOUT";
      throw timeoutErr;
    }
    throw classifiedError(err);
  } finally {
    if (timer) clearTimeout(timer);
  }
  if (!res || !res.ok) {
    const err = new Error(`iTunes music search failed (HTTP ${res ? res.status : "no response"})`);
    err.zkErrorClass = res && res.status === 429 ? "rate-limit" : "network";
    if (err.zkErrorClass === "rate-limit") err.code = "RATE_LIMITED";
    err.statusCode = res ? res.status : null;
    throw err;
  }
  const data = typeof res.json === "function" ? await res.json() : res.json;
  const results = data && Array.isArray(data.results) ? data.results : [];
  return results.map((r) => normalizeTrack(r, "itunes")).filter(Boolean);
}

// ---------- preview byte cache (v3.1.1) ----------

function previewCacheDirOf(deps = {}) {
  return deps.previewCacheDir || process.env.ZK_MUSIC_CACHE_DIR || path.join(os.tmpdir(), "zk-music-cache");
}

function previewCacheKeyOf(track) {
  const t = track || {};
  const id = String(t.trackId || t.id || "").replace(/[^\w-]/g, "");
  if (id) return id;
  const url = String(t.previewUrl || "");
  if (!url) return "";
  return `u${crypto.createHash("sha1").update(url).digest("hex").slice(0, 16)}`;
}

function previewExtOf(contentType, url) {
  const type = String(contentType || "").toLowerCase();
  if (type.includes("audio/mpeg")) return "mp3";
  if (type.includes("audio/ogg")) return "ogg";
  if (type.includes("audio/wav")) return "wav";
  const m = String(url || "").match(/\.(m4a|mp3|ogg|wav)(?:[?#]|$)/i);
  return m ? m[1].toLowerCase() : "m4a";
}

function previewContentTypeOf(ext) {
  if (ext === "mp3") return "audio/mpeg";
  if (ext === "ogg") return "audio/ogg";
  if (ext === "wav") return "audio/wav";
  return "audio/mp4";
}

function createMusic(session, http, graphql, sender, deps = {}) {
  const fetchImpl = deps.fetchImpl || null;
  const log = typeof deps.log === "function" ? deps.log : ((line) => console.log(line));
  const mlog = (line) => { try { log(`[ZK Music] ${line}`); } catch (_) { /* logging must never break a send */ } };
  // v3.1.1: while a preview downloads, warm the
  // Facebook upload connection in parallel (wired by
  // index.js to the HTTP client's keep-alive pool) so
  // the upload TLS handshake overlaps the fetch instead
  // of stacking after it.
  const warmUploadHost = typeof deps.warmUploadHost === "function" ? deps.warmUploadHost : null;

  // Boot warm-up (DNS + TLS) for the music hosts —
  // skipped under the test runner and when a fetch is
  // injected, so tests never touch the network.
  if (!deps.fetchImpl && deps.warmConnections !== false && !process.env.NODE_TEST_CONTEXT && process.env.ZK_MUSIC_WARM !== "0") {
    warmMusicConnections().catch(() => {});
    if (warmUploadHost) Promise.resolve().then(() => warmUploadHost()).catch(() => {});
  }

  // ---------- search: iTunes direct + cache ----------

  const searchCache = new Map();

  async function searchMusicImpl(query, opts = {}) {
    const q = String(query || "").trim();
    if (!q) throw validationError("Please pass a song name to search");
    const limit = Math.min(Math.max(Number(opts.limit) || 5, 1), 25);
    const cacheKey = `${q.toLowerCase()}|${limit}`;
    const cached = searchCache.get(cacheKey);
    if (cached) {
      if (cached.promise) {
        mlog(`search cache wait query="${q}"`);
        return cached.promise;
      }
      const ttl = cached.result.tracks.length ? SEARCH_CACHE_TTL_MS : SEARCH_EMPTY_CACHE_TTL_MS;
      if (Date.now() - cached.at < ttl) {
        mlog(`search cache hit query="${q}" source=itunes tracks=${cached.result.tracks.length} searchMs=0`);
        return {
          tracks: [...cached.result.tracks],
          source: "itunes",
          rateLimited: cached.result.rateLimited
        };
      }
      searchCache.delete(cacheKey);
    }
    const promise = runSearch(q, limit);
    searchCache.set(cacheKey, { promise });
    try {
      const result = await promise;
      if (searchCache.size > SEARCH_CACHE_MAX) {
        searchCache.delete(searchCache.keys().next().value);
      }
      searchCache.set(cacheKey, { at: Date.now(), result });
      return result;
    } catch (err) {
      searchCache.delete(cacheKey);
      throw err;
    }
  }

  async function runSearch(q, limit) {
    const startedAt = Date.now();
    const itunesTimeoutMs = Number(deps.itunesTimeoutMs) > 0 ? Number(deps.itunesTimeoutMs) : ITUNES_TIMEOUT_MS;
    let tracks;
    try {
      tracks = await searchMusicItunes(q, { limit, fetchImpl, timeoutMs: itunesTimeoutMs });
    } catch (err) {
      if (isRateLimited(err)) throw rateLimitedError(errorText(err) || undefined);
      // One fast retry on a timeout/network failure —
      // a single Ohio egress blip must not ❌ the
      // command when a second 1.5s attempt lands.
      mlog(`search retry reason=${errorText(err).slice(0, 60)}`);
      tracks = await searchMusicItunes(q, { limit, fetchImpl, timeoutMs: itunesTimeoutMs }).catch((retryErr) => {
        if (isRateLimited(retryErr)) throw rateLimitedError(errorText(retryErr) || undefined);
        throw classifiedError(retryErr);
      });
    }
    const out = { tracks, source: "itunes", rateLimited: false };
    mlog(`search done query="${q}" source=itunes tracks=${tracks.length} searchMs=${Date.now() - startedAt}`);
    return out;
  }

  function searchMusic(query, opts, callback) {
    if (typeof opts === "function") {
      callback = opts;
      opts = {};
    }
    return dual(searchMusicImpl(query, opts || {}).catch((e) => { throw classifiedError(e); }), callback);
  }

  // ---------- preview bytes: disk cache + fetch ----------

  const previewIndex = new Map(); // key -> { path, bytes, at, ext }
  const previewInflight = new Map(); // key -> Promise
  let previewScanDone = false;

  function previewFileOf(key, ext) {
    return path.join(previewCacheDirOf(deps), `${key}.${ext}`);
  }

  // One lazy disk scan so files from earlier in this
  // instance's life (or a warm tmp dir) count as hits
  // without an index file to keep in sync.
  async function previewScan() {
    if (previewScanDone) return;
    previewScanDone = true;
    try {
      const dir = previewCacheDirOf(deps);
      const names = await fsp.readdir(dir).catch(() => []);
      const now = Date.now();
      for (const name of names) {
        const m = name.match(/^([\w-]+)\.(m4a|mp3|ogg|wav)$/i);
        if (!m) continue;
        const filePath = path.join(dir, name);
        const stat = await fsp.stat(filePath).catch(() => null);
        if (!stat || stat.size === 0) continue;
        if (now - stat.mtimeMs > PREVIEW_CACHE_TTL_MS) {
          await fsp.rm(filePath, { force: true }).catch(() => {});
          continue;
        }
        previewIndex.set(m[1], { path: filePath, bytes: stat.size, at: stat.mtimeMs, ext: m[2].toLowerCase() });
      }
    } catch (_) { /* cache scan is best-effort */ }
  }

  async function previewEvict(keepKey) {
    const maxFiles = Number(deps.previewCacheMaxFiles) > 0 ? Number(deps.previewCacheMaxFiles) : PREVIEW_CACHE_MAX_FILES;
    const maxBytes = Number(deps.previewCacheMaxBytes) > 0 ? Number(deps.previewCacheMaxBytes) : PREVIEW_CACHE_MAX_BYTES;
    let totalBytes = [...previewIndex.values()].reduce((sum, e) => sum + (e.bytes || 0), 0);
    while (previewIndex.size > maxFiles || totalBytes > maxBytes) {
      const oldestKey = previewIndex.keys().next().value;
      if (oldestKey === undefined || oldestKey === keepKey) break;
      const oldest = previewIndex.get(oldestKey);
      previewIndex.delete(oldestKey);
      totalBytes -= (oldest && oldest.bytes) || 0;
      if (oldest && oldest.path) await fsp.rm(oldest.path, { force: true }).catch(() => {});
    }
  }

  async function previewFetchBytes(url) {
    const fetchFn = getMusicFetch(fetchImpl);
    if (!fetchFn) {
      const err = new Error("fetch is not available for the music preview");
      err.zkErrorClass = "network";
      throw err;
    }
    const timeoutMs = Number(deps.previewTimeoutMs) > 0 ? Number(deps.previewTimeoutMs) : PREVIEW_TIMEOUT_MS;
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    if (timer && typeof timer.unref === "function") timer.unref();
    let res;
    try {
      res = await fetchFn(url, {
        headers: { "User-Agent": "ZKBot/2.9" },
        redirect: "follow",
        signal: controller ? controller.signal : undefined
      });
    } catch (err) {
      if (controller && controller.signal.aborted) {
        const timeoutErr = new Error(`Music preview timed out after ${timeoutMs}ms`);
        timeoutErr.zkErrorClass = "network";
        timeoutErr.code = "ZK_TIMEOUT";
        throw timeoutErr;
      }
      throw classifiedError(err);
    } finally {
      if (timer) clearTimeout(timer);
    }
    if (!res || !res.ok) {
      const err = new Error(`Music preview failed (HTTP ${res ? res.status : "no response"})`);
      err.zkErrorClass = "network";
      throw err;
    }
    const contentType = res.headers && typeof res.headers.get === "function"
      ? String(res.headers.get("content-type") || "")
      : "";
    let buffer;
    if (typeof res.arrayBuffer === "function") {
      buffer = Buffer.from(await res.arrayBuffer());
    } else if (res.body && typeof res.body[Symbol.asyncIterator] === "function") {
      const chunks = [];
      let total = 0;
      for await (const chunk of res.body) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        total += buf.length;
        if (total > PREVIEW_MAX_BYTES) break;
        chunks.push(buf);
      }
      buffer = Buffer.concat(chunks);
    } else {
      const err = new Error("Music preview body could not be read");
      err.zkErrorClass = "network";
      throw err;
    }
    if (!buffer.length) {
      const err = new Error("Music preview is empty (0 bytes)");
      err.zkErrorClass = "network";
      err.code = "ZK_ATTACH_EMPTY";
      throw err;
    }
    if (buffer.length > PREVIEW_MAX_BYTES) {
      const err = new Error("Music preview exceeds the maximum size");
      err.zkErrorClass = "network";
      throw err;
    }
    return { buffer, contentType };
  }

  async function getMusicPreviewImpl(track, opts = {}) {
    const t = normalizeTrack(track, track && track.source) || track || {};
    const url = String(t.previewUrl || "");
    if (!url) throw validationError("Track has no preview URL");
    const key = previewCacheKeyOf(t);
    await previewScan();
    const hit = key ? previewIndex.get(key) : null;
    if (hit) {
      if (Date.now() - hit.at > PREVIEW_CACHE_TTL_MS) {
        previewIndex.delete(key);
        await fsp.rm(hit.path, { force: true }).catch(() => {});
      } else {
        const buffer = await fsp.readFile(hit.path).catch(() => null);
        if (buffer && buffer.length) {
          // LRU touch: re-insert as most-recently-used.
          previewIndex.delete(key);
          previewIndex.set(key, { ...hit, bytes: buffer.length, at: Date.now() });
          mlog(`preview winner=cache trackId=${key} bytes=${buffer.length} fetchMs=0`);
          return {
            buffer,
            filename: `zk-music-preview.${hit.ext}`,
            contentType: previewContentTypeOf(hit.ext),
            fromCache: true,
            fetchMs: 0,
            bytes: buffer.length
          };
        }
        previewIndex.delete(key);
      }
    }
    if (key && previewInflight.has(key)) return previewInflight.get(key);
    const job = (async () => {
      const startedAt = Date.now();
      // Overlap the upload TLS handshake with the
      // preview download (fire-and-forget warm).
      if (warmUploadHost) Promise.resolve().then(() => warmUploadHost()).catch(() => {});
      const { buffer, contentType } = await previewFetchBytes(url);
      const fetchMs = Date.now() - startedAt;
      const ext = previewExtOf(contentType, url);
      mlog(`preview fetch trackId=${key || "?"} bytes=${buffer.length} fetchMs=${fetchMs}`);
      if (key) {
        try {
          await fsp.mkdir(previewCacheDirOf(deps), { recursive: true });
          const dest = previewFileOf(key, ext);
          const tmp = `${dest}.tmp-${process.pid}`;
          await fsp.writeFile(tmp, buffer);
          await fsp.rename(tmp, dest);
          previewIndex.delete(key);
          previewIndex.set(key, { path: dest, bytes: buffer.length, at: Date.now(), ext });
          await previewEvict(key);
        } catch (_) { /* cache store is best-effort */ }
      }
      return {
        buffer,
        filename: `zk-music-preview.${ext}`,
        contentType: contentType || previewContentTypeOf(ext),
        fromCache: false,
        fetchMs,
        bytes: buffer.length
      };
    })();
    if (key) {
      previewInflight.set(key, job);
      job.then(() => previewInflight.delete(key), () => previewInflight.delete(key));
    }
    return job;
  }

  function getMusicPreview(track, opts, callback) {
    if (typeof opts === "function") {
      callback = opts;
      opts = {};
    }
    return dual(getMusicPreviewImpl(track, opts || {}).catch((e) => { throw classifiedError(e); }), callback);
  }

  return { searchMusic, getMusicPreview };
}

module.exports = {
  createMusic,
  normalizeTrack,
  formatDuration,
  buildMusicCaption,
  buildMusicAudioCaption,
  buildMusicFallbackMessage,
  searchMusicItunes,
  previewCacheKeyOf,
  previewCacheDirOf,
  warmMusicConnections,
  isRateLimited,
  isTimeoutError,
  ITUNES_TIMEOUT_MS,
  SEARCH_CACHE_TTL_MS,
  PREVIEW_TIMEOUT_MS,
  PREVIEW_CACHE_TTL_MS,
  PREVIEW_CACHE_MAX_FILES,
  PREVIEW_CACHE_MAX_BYTES
};
