'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');
const net = require('net');
const dns = require('dns').promises;
const { Readable } = require('stream');
const { execFile, spawn } = require('child_process');

// ---------------------------------------------------------------------------
// Configuration (all optional, set via environment variables)
// ---------------------------------------------------------------------------
const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const PUBLIC_DIR = path.join(__dirname, 'public');
const PLUGINS_DIR = path.join(__dirname, 'plugins');
const DOWNLOAD_DIR = path.resolve(process.env.DOWNLOAD_DIR || path.join(__dirname, 'downloads'));
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const COOKIES_FILE = path.join(DATA_DIR, 'cookies.txt');
const LEGACY_COOKIE_FILES = [path.join(__dirname, 'cookies.txt'), path.join(DOWNLOAD_DIR, 'cookies.txt')];

const UPSTREAM = (process.env.COBALT_UPSTREAM_URL || '').trim();
const ACCESS_TOKEN = (process.env.ACCESS_TOKEN || '').trim();
const PUBLIC_URL = (process.env.PUBLIC_URL || '').trim().replace(/\/+$/, '');
const CORS_ORIGIN = (process.env.CORS_ORIGIN || '').trim();
const ALLOW_PRIVATE_URLS = process.env.ALLOW_PRIVATE_URLS === '1';
const MAX_FILESIZE = (process.env.MAX_FILESIZE || '4G').trim();
const MAX_JOBS = Math.max(1, Number(process.env.MAX_CONCURRENT_JOBS || 2));
const MAX_QUEUE = Math.max(0, Number(process.env.MAX_QUEUE || 8));
const JOB_TIMEOUT_MS = Math.max(1, Number(process.env.JOB_TIMEOUT_MINUTES || 30)) * 60 * 1000;
const TUNNEL_TTL_MS = Math.max(1, Number(process.env.TUNNEL_TTL_HOURS || 24)) * 60 * 60 * 1000;
const RETENTION_DAYS = Math.max(0, Number(process.env.FILE_RETENTION_DAYS || 0));
const IS_WIN = process.platform === 'win32';
const PYTHON_BIN = process.env.PYTHON_BIN || (IS_WIN ? 'python' : 'python3');

const BROWSERS = new Set(['edge', 'chrome', 'firefox', 'brave']);
const ENUMS = {
  videoQuality: ['max', '2160', '1440', '1080', '720', '480', '360', '240', '144'],
  audioFormat: ['mp3', 'best', 'wav', 'ogg', 'opus'],
  audioBitrate: ['320', '256', '128', '96', '64', '8'],
  downloadMode: ['auto', 'audio', 'mute', 'gif'],
  youtubeVideoCodec: ['h264', 'av1', 'vp9'],
  container: ['mp4', 'mkv', 'webm'],
  filenameStyle: ['pretty', 'classic', 'basic', 'nerdy'],
  subtitleLang: ['none', 'zh-TW,zh-Hant,zh', 'en', 'ja'],
  engineMode: ['auto', 'yt-dlp', 'cobalt-official']
};

for (const dir of [DOWNLOAD_DIR, DATA_DIR]) {
  fs.mkdirSync(dir, { recursive: true });
}

// Migrate legacy cookies out of shared downloads folder into private DATA_DIR
for (const legacy of LEGACY_COOKIE_FILES) {
  try {
    if (fs.existsSync(legacy) && !fs.existsSync(COOKIES_FILE)) {
      fs.copyFileSync(legacy, COOKIES_FILE);
      fs.unlinkSync(legacy);
    }
  } catch (_) {}
}

// 128-bit tunnel id -> { filePath, filename, mimeType, size, createdAt }
const tunnelStore = new Map();
// Brute-force limiter for ACCESS_TOKEN: ip -> { count, resetAt }
const authFailures = new Map();

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.gif': 'image/gif',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm',
  '.mkv': 'video/x-matroska',
  '.mp3': 'audio/mpeg',
  '.m4a': 'audio/mp4',
  '.wav': 'audio/wav',
  '.opus': 'audio/ogg',
  '.ogg': 'audio/ogg'
};

class HttpError extends Error {
  constructor(statusCode, code, message) {
    super(message);
    this.statusCode = statusCode;
    this.code = code;
  }
}

function getLanIps() {
  const ips = [];
  for (const [name, list] of Object.entries(os.networkInterfaces())) {
    for (const item of list || []) {
      if (item.family === 'IPv4' && !item.internal) ips.push({ interface: name, address: item.address });
    }
  }
  return ips;
}

function rawRemoteIp(req) {
  return req.socket.remoteAddress || 'unknown';
}

// Effective client IP for rate-limiting (respects X-Real-IP / X-Forwarded-For only from local/bridge reverse proxy)
function clientIp(req) {
  const raw = rawRemoteIp(req);
  const cleanRaw = raw.replace(/^::ffff:/i, '');
  if (cleanRaw === '127.0.0.1' || cleanRaw === '::1' || isPrivateIp(cleanRaw)) {
    const xri = String(req.headers['x-real-ip'] || '').trim();
    if (xri) return xri;
    const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    if (xff) return xff;
  }
  return cleanRaw || 'unknown';
}

// True direct loopback (never true when proxied from the outside world via Synology Nginx Reverse Proxy!)
function isLoopback(req) {
  if (req.headers['x-forwarded-for'] || req.headers['x-real-ip'] || req.headers['x-forwarded-host']) {
    return false;
  }
  const addr = rawRemoteIp(req);
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest();
}

function checkAuthRateLimit(req) {
  const ip = clientIp(req);
  const entry = authFailures.get(ip);
  if (!entry) return;
  if (Date.now() > entry.resetAt) {
    authFailures.delete(ip);
    return;
  }
  if (entry.count >= 10) {
    throw new HttpError(429, 'error.api.auth.ratelimit', '密碼嘗試次數過多，請 5 分鐘後再試');
  }
}

function recordAuthFailure(req) {
  const ip = clientIp(req);
  const now = Date.now();
  const entry = authFailures.get(ip);
  if (!entry || now > entry.resetAt) {
    authFailures.set(ip, { count: 1, resetAt: now + 5 * 60 * 1000 });
  } else {
    entry.count += 1;
  }
}

function tokenOk(req) {
  if (!ACCESS_TOKEN) return false;
  const auth = String(req.headers.authorization || '');
  const provided = auth.toLowerCase().startsWith('bearer ')
    ? auth.slice(7).trim()
    : String(req.headers['x-access-token'] || '').trim();
  if (!provided) return false;
  return crypto.timingSafeEqual(sha256(provided), sha256(ACCESS_TOKEN));
}

function isAuthorized(req) {
  return !ACCESS_TOKEN || tokenOk(req);
}

function isOwner(req) {
  return isLoopback(req) || tokenOk(req);
}

function applyBaseHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  if (CORS_ORIGIN) {
    res.setHeader('Access-Control-Allow-Origin', CORS_ORIGIN);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, Authorization, X-Access-Token');
    res.setHeader('Access-Control-Expose-Headers', 'Content-Disposition');
  }
}

function sendJson(res, statusCode, payload) {
  if (res.headersSent) return res.end();
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(payload));
}

function sendError(res, statusCode, code, message) {
  sendJson(res, statusCode, { status: 'error', error: { code, message } });
}

function sendText(res, statusCode, text) {
  if (res.headersSent) return res.end();
  res.writeHead(statusCode, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(text);
}

function readJsonBody(req, limitBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      fn(value);
    };
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limitBytes) {
        finish(reject, new HttpError(413, 'error.api.body_too_large', '請求內容過大'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return finish(resolve, {});
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object');
        finish(resolve, parsed);
      } catch (_) {
        finish(reject, new HttpError(400, 'error.api.invalid_body', 'JSON 格式錯誤'));
      }
    });
    req.on('error', (err) => finish(reject, err));
  });
}

function pick(value, allowed, fallback) {
  const v = String(value ?? '');
  return allowed.includes(v) ? v : fallback;
}

function publicBase(req) {
  if (PUBLIC_URL) return PUBLIC_URL;
  const fwdProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  const proto = fwdProto === 'https' ? 'https' : 'http';
  const rawHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const host = /^[A-Za-z0-9.\-:[\]]{1,255}$/.test(rawHost) ? rawHost : `localhost:${PORT}`;
  return `${proto}://${host}`;
}

function contentDisposition(filename) {
  const clean = String(filename || 'download').replace(/[\x00-\x1F\x7F]/g, '').slice(0, 200) || 'download';
  const ascii = clean.replace(/[^\x20-\x7E]/g, '_').replace(/["\\]/g, '_');
  const encoded = encodeURIComponent(clean).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`;
}

// ---------------------------------------------------------------------------
// SSRF protection
// ---------------------------------------------------------------------------
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19));
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    if (lower === '::' || lower === '::1') return true;
    const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateIp(mapped[1]);
    return /^f[cd]/.test(lower) || /^fe[89ab]/.test(lower) || /^ff/.test(lower);
  }
  return true;
}

function extractCleanUrl(raw) {
  if (typeof raw !== 'string') return '';
  const match = raw.trim().match(/https?:\/\/[^\s<>"'，。！？；：（）【】「」『』]+/i);
  if (!match) return raw.trim();
  return match[0].replace(/[.,!?;:)'"\]>]+$/, '');
}

async function validateMediaUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 4096) {
    throw new HttpError(400, 'error.api.link.invalid', '請提供有效的 http/https 媒體連結');
  }
  const cleaned = extractCleanUrl(raw);
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch (_) {
    throw new HttpError(400, 'error.api.link.invalid', '請提供有效的 http/https 媒體連結');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new HttpError(400, 'error.api.link.invalid', '只支援 http/https 連結');
  }
  if (ALLOW_PRIVATE_URLS) return parsed.href;

  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const blockedName = !host.includes('.') || /\.(local|localhost|internal|lan|home|arpa)$/.test(host) || host === 'localhost';
  if (blockedName) {
    throw new HttpError(400, 'error.api.link.private', '基於安全考量，不允許下載內部網路的位址');
  }
  let addresses;
  if (net.isIP(host)) {
    addresses = [host];
  } else {
    try {
      addresses = (await dns.lookup(host, { all: true, verbatim: true })).map((a) => a.address);
    } catch (_) {
      throw new HttpError(400, 'error.api.link.dns', '無法解析此網址的網域名稱');
    }
  }
  if (!addresses.length || addresses.some(isPrivateIp)) {
    throw new HttpError(400, 'error.api.link.private', '基於安全考量，不允許下載內部網路的位址');
  }
  return parsed.href;
}

// ---------------------------------------------------------------------------
// Concurrency limiter
// ---------------------------------------------------------------------------
function createLimiter(max, maxQueue) {
  let active = 0;
  const queue = [];
  const next = () => {
    if (active >= max || !queue.length) return;
    active += 1;
    const { fn, resolve, reject } = queue.shift();
    Promise.resolve()
      .then(fn)
      .then(resolve, reject)
      .finally(() => {
        active -= 1;
        next();
      });
  };
  return {
    run(fn) {
      if (active >= max && queue.length >= maxQueue) {
        return Promise.reject(new HttpError(429, 'error.api.busy', '伺服器同時下載任務已滿，請稍後再試'));
      }
      return new Promise((resolve, reject) => {
        queue.push({ fn, resolve, reject });
        next();
      });
    },
    stats: () => ({ active, queued: queue.length })
  };
}

const downloadLimiter = createLimiter(MAX_JOBS, MAX_QUEUE);
const previewLimiter = createLimiter(3, 10);

// ---------------------------------------------------------------------------
// yt-dlp engine (supports real-time progress callbacks & true cancellation)
// ---------------------------------------------------------------------------
function activeCookiesFile() {
  return fs.existsSync(COOKIES_FILE) ? COOKIES_FILE : null;
}

function cookieArgs(source, owner) {
  if (IS_WIN && owner && BROWSERS.has(source)) return ['--cookies-from-browser', source];
  const file = activeCookiesFile();
  return file ? ['--cookies', file] : [];
}

const SUBPROCESS_ENV = { ...process.env, PYTHONUTF8: '1', PYTHONIOENCODING: 'utf-8' };

function baseYtDlpArgs() {
  const args = [
    '-m', 'yt_dlp',
    '--ignore-config',
    '--encoding', 'utf-8',
    '--no-playlist',
    '--no-warnings',
    '--socket-timeout', '20',
    '--js-runtimes', `node:${process.execPath}`
  ];
  if (fs.existsSync(PLUGINS_DIR)) {
    args.push('--plugin-dirs', PLUGINS_DIR);
  }
  if (MAX_FILESIZE && /^[0-9.]+[KMGTP]?$/i.test(MAX_FILESIZE)) {
    args.push('--max-filesize', MAX_FILESIZE);
  }
  return args;
}

// ---------------------------------------------------------------------------
// Netscape cookies.txt reader + Native Meta (Threads & Instagram) helpers
// ---------------------------------------------------------------------------
function readCookiesForDomains(domains) {
  const file = activeCookiesFile();
  if (!file) return { cookieHeader: '', map: {}, hasSession: false };
  let raw = '';
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (_) {
    return { cookieHeader: '', map: {}, hasSession: false };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const normalizedTargets = domains.map((d) => d.toLowerCase().replace(/^\.+/, ''));
  const byDomainRank = new Map();

  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const line = trimmed.startsWith('#HttpOnly_') ? trimmed.slice('#HttpOnly_'.length) : trimmed;
    if (line.startsWith('#')) continue;
    const parts = line.split('\t');
    if (parts.length < 7) continue;
    const domain = parts[0].toLowerCase().replace(/^\.+/, '');
    const rank = normalizedTargets.findIndex((t) => domain === t || domain.endsWith(`.${t}`));
    if (rank === -1) continue;
    const exp = Number(parts[4]);
    if (Number.isFinite(exp) && exp > 0 && exp < nowSec) continue;
    const name = parts[5].trim();
    const value = parts.slice(6).join('\t').trim();
    if (!name || /[\r\n;\x00-\x1f]/.test(name) || /[\r\n\x00-\x1f]/.test(value)) continue;
    const existing = byDomainRank.get(name);
    if (!existing || rank < existing.rank) {
      byDomainRank.set(name, { rank, value });
    }
  }

  const map = {};
  const pairs = [];
  for (const [name, { value }] of byDomainRank.entries()) {
    map[name] = value;
    pairs.push(`${name}=${value}`);
  }
  return {
    cookieHeader: pairs.join('; '),
    map,
    hasSession: Boolean(map.sessionid)
  };
}

const THREADS_URL_RE = /^https?:\/\/(?:www\.)?threads\.(?:com|net)\/(?:@?(?!share\/)[^/?#]+\/post\/|post\/|t\/)([\w-]+)/i;
const THREADS_ANY_RE = /^https?:\/\/(?:www\.)?threads\.(?:com|net)\//i;
const THREADS_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const THREADS_PROVIDERS = [
  'BarcelonaHasDearAlgoConsumption', 'BarcelonaIsLoggedIn', 'BarcelonaHasEventBadge',
  'BarcelonaThreadsWebCachingImprovements', 'BarcelonaIsSearchDiscoveryEnabled',
  'BarcelonaHasCommunities', 'BarcelonaHasGameScoreShare', 'BarcelonaHasPublicViewCountCard',
  'BarcelonaHasScorecardCommunity', 'BarcelonaHasMusic', 'BarcelonaHasGhostPostEmojiActivation',
  'BarcelonaOptionalCookiesEnabled', 'BarcelonaHasDearAlgoWebProduction', 'BarcelonaIsCrawler',
  'BarcelonaHasDisplayNames', 'BarcelonaHasCommunityTopContributors', 'BarcelonaCanSeeSponsoredContent',
  'BarcelonaShouldShowFediverseM075Features', 'BarcelonaIsInternalUser'
];

function threadsShortcodeToPk(code) {
  let id = 0n;
  // Meta private post shortcodes append 28 signature chars after the 11-char base64 PK
  for (const ch of String(code || '').slice(0, 11)) {
    const idx = THREADS_CHARS.indexOf(ch);
    if (idx === -1) break;
    id = id * 64n + BigInt(idx);
  }
  return id.toString();
}

function findMetaPostInHtml(html, expectedShortcode) {
  if (typeof html !== 'string' || !html) return null;
  const codePrefix = String(expectedShortcode || '').slice(0, 11);
  const candidates = [];
  const re = /<script[^>]+type=["']application\/json["'][^>]*data-sjs[^>]*>([\s\S]+?)<\/script>/gi;
  let match;
  while ((match = re.exec(html)) !== null) {
    let blob;
    try {
      blob = JSON.parse(match[1]);
    } catch (_) {
      continue;
    }
    const stack = [blob];
    while (stack.length) {
      const cur = stack.pop();
      if (!cur || typeof cur !== 'object') continue;
      if (Array.isArray(cur)) {
        for (let i = 0; i < cur.length; i += 1) stack.push(cur[i]);
        continue;
      }
      if (cur.if_not_gated_logged_out && typeof cur.if_not_gated_logged_out === 'object') {
        candidates.push(cur.if_not_gated_logged_out);
      }
      if (
        (typeof cur.code === 'string' || typeof cur.shortcode === 'string') &&
        (cur.video_versions || cur.carousel_media || cur.image_versions2 || cur.video_url || cur.display_url)
      ) {
        candidates.push(cur);
      }
      for (const val of Object.values(cur)) {
        if (val && typeof val === 'object') stack.push(val);
      }
    }
  }
  if (!candidates.length) return null;
  if (codePrefix) {
    const exact = candidates.find((c) => String(c.code || c.shortcode || '').startsWith(codePrefix));
    if (exact) return exact;
  }
  return candidates[0];
}

async function queryThreadsPost(url) {
  const auth = readCookiesForDomains(['threads.com', 'threads.net', 'instagram.com']);
  let targetUrl = url;
  let m = targetUrl.match(THREADS_URL_RE);
  // Resolve /share/XXXX mobile shortlinks via redirect Location header
  if (!m && /^https?:\/\/(?:www\.)?threads\.(?:com|net)\/share\//i.test(targetUrl)) {
    try {
      const headers = {
        'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Sec-Fetch-Dest': 'document',
        'Sec-Fetch-Mode': 'navigate',
        'Sec-Fetch-Site': 'none'
      };
      if (auth.cookieHeader) headers.Cookie = auth.cookieHeader;
      const r = await fetch(targetUrl, {
        redirect: 'manual',
        headers,
        signal: AbortSignal.timeout(8000)
      });
      const loc = r.headers.get('location');
      if (loc) {
        targetUrl = await validateMediaUrl(new URL(loc, 'https://www.threads.com').href);
        m = targetUrl.match(THREADS_URL_RE);
      }
    } catch (_) {}
  }
  if (!m) return { post: null, shortcode: '', hasAuth: auth.hasSession };
  const shortcode = m[1];
  const vars = { postID: threadsShortcodeToPk(shortcode) };
  for (const p of THREADS_PROVIDERS) vars[`__relay_internal__pv__${p}relayprovider`] = false;
  if (auth.hasSession) {
    vars.__relay_internal__pv__BarcelonaIsLoggedInrelayprovider = true;
  }

  try {
    const gqlHeaders = {
      'Accept': '*/*',
      'Accept-Language': 'en-US,en;q=0.9',
      'Cache-Control': 'no-cache',
      'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
      'Origin': 'https://www.threads.com',
      'Pragma': 'no-cache',
      'Referer': targetUrl,
      'Sec-Fetch-Dest': 'empty',
      'Sec-Fetch-Mode': 'cors',
      'Sec-Fetch-Site': 'same-origin',
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36',
      'X-ASBD-ID': '129477',
      'X-FB-Friendly-Name': 'BarcelonaPermalinkMobilePostColumnPageQuery',
      'X-FB-LSD': '1',
      'X-IG-App-ID': '238260118697367',
      'X-Requested-With': 'XMLHttpRequest'
    };
    if (auth.cookieHeader) gqlHeaders.Cookie = auth.cookieHeader;
    if (auth.map.csrftoken) gqlHeaders['X-CSRFToken'] = auth.map.csrftoken;

    const resp = await fetch('https://www.threads.com/api/graphql', {
      method: 'POST',
      headers: gqlHeaders,
      body: new URL(
        `http://localhost/?lsd=1&variables=${encodeURIComponent(JSON.stringify(vars))}&doc_id=26742885138663415`
      ).searchParams.toString(),
      signal: AbortSignal.timeout(15000)
    });
    if (resp.ok) {
      const data = await resp.json();
      if (data?.data?.media) {
        return { post: data.data.media, shortcode, hasAuth: auth.hasSession };
      }
    }
  } catch (_) {}

  // Fallback: SSR HTML data-sjs extraction (supports private 39-char URLs with cookies & doc_id rotations)
  try {
    const pageHeaders = {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36',
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'en-US,en;q=0.9',
      'Sec-Fetch-Dest': 'document',
      'Sec-Fetch-Mode': 'navigate',
      'Sec-Fetch-Site': 'none'
    };
    if (auth.cookieHeader) pageHeaders.Cookie = auth.cookieHeader;
    const pageResp = await fetch(targetUrl, {
      headers: pageHeaders,
      signal: AbortSignal.timeout(12000)
    });
    if (pageResp.ok) {
      const html = await pageResp.text();
      const sjsPost = findMetaPostInHtml(html, shortcode);
      if (sjsPost) return { post: sjsPost, shortcode, hasAuth: auth.hasSession };
    }
  } catch (_) {}

  return { post: null, shortcode, hasAuth: auth.hasSession };
}

function extractThreadsMediaNodes(post, videoQuality = 'max') {
  let root = post;
  if (!root.video_versions && !root.carousel_media && !root.image_versions2?.candidates?.length && !root.video_url && !root.display_url) {
    root =
      post?.text_post_app_info?.linked_inline_media ||
      post?.text_post_app_info?.share_info?.quoted_post ||
      post?.text_post_app_info?.share_info?.reposted_post ||
      post;
  }
  const sidecarNodes = Array.isArray(root.edge_sidecar_to_children?.edges)
    ? root.edge_sidecar_to_children.edges.map((e) => e?.node).filter(Boolean)
    : [];
  const items = Array.isArray(root.carousel_media) && root.carousel_media.length > 0
    ? root.carousel_media
    : (sidecarNodes.length > 0 ? sidecarNodes : [root]);
  const out = [];
  const cap = videoQuality === 'max' ? 0 : (Number(videoQuality) || 1080);

  for (const item of items) {
    const videos = (item.video_versions || [])
      .filter((v) => v?.url)
      .sort((a, b) => {
        const areaDiff = ((b.width || 0) * (b.height || 0)) - ((a.width || 0) * (a.height || 0));
        if (areaDiff !== 0) return areaDiff;
        if (a.type === 101 && b.type !== 101) return -1;
        if (b.type === 101 && a.type !== 101) return 1;
        return 0;
      });
    const images = (item.image_versions2?.candidates || [])
      .filter((img) => img?.url)
      .sort((a, b) => (b.width || 0) * (b.height || 0) - (a.width || 0) * (a.height || 0));

    if (videos.length > 0) {
      let chosen = videos[0];
      if (cap > 0) {
        const within = videos.filter((v) => v.width && v.height && Math.min(v.width, v.height) <= cap);
        if (within.length) chosen = within[0];
      }
      out.push({
        type: 'video',
        url: chosen.url,
        ext: '.mp4',
        thumb: images[0]?.url || item.display_url || '',
        duration: Number(item.video_duration) || 0
      });
    } else if (item.is_video && item.video_url) {
      out.push({
        type: 'video',
        url: item.video_url,
        ext: '.mp4',
        thumb: item.display_url || images[0]?.url || '',
        duration: Number(item.video_duration) || 0
      });
    } else if (images.length > 0) {
      out.push({ type: 'photo', url: images[0].url, ext: '.jpg', thumb: images[0].url, duration: 0 });
    } else if (item.display_url) {
      out.push({ type: 'photo', url: item.display_url, ext: '.jpg', thumb: item.display_url, duration: 0 });
    }
  }
  return out;
}

async function saveRemoteMediaToTunnel(mediaUrl, cleanFilename, req, {
  onEvent,
  signal,
  referer = 'https://www.threads.com/',
  sourceName = 'Threads',
  errorCode = 'error.api.threads.cdn'
} = {}) {
  const safeMediaUrl = await validateMediaUrl(mediaUrl);
  const id = crypto.randomBytes(16).toString('hex');
  const safeName = cleanFilename.replace(/[<>:"/\\|?*\x00-\x1F]/g, '_').slice(0, 120);
  const filePath = path.join(DOWNLOAD_DIR, `${id}_${safeName}`);
  const resp = await fetch(safeMediaUrl, {
    headers: {
      'Referer': referer,
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36'
    },
    signal
  });
  if (!resp.ok || !resp.body) throw new HttpError(400, errorCode, `無法從 ${sourceName} CDN 取得媒體檔案`);

  const total = Number(resp.headers.get('content-length') || 0);
  let downloaded = 0;
  const startTime = Date.now();
  let lastEmit = 0;
  const outStream = fs.createWriteStream(filePath);

  try {
    const reader = resp.body.getReader();
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      downloaded += value.byteLength;
      outStream.write(Buffer.from(value));
      if (onEvent && total > 0) {
        const now = Date.now();
        if (now - lastEmit >= 160) {
          lastEmit = now;
          const elapsedSec = Math.max(0.1, (now - startTime) / 1000);
          const mbps = (downloaded / 1048576 / elapsedSec).toFixed(1);
          onEvent({
            type: 'progress',
            percent: Math.min(100, (downloaded / total) * 100),
            speed: `${mbps} MiB/s`,
            eta: ''
          });
        }
      }
    }
    await new Promise((res, rej) => {
      outStream.end(() => res());
      outStream.on('error', rej);
    });
  } catch (err) {
    outStream.destroy();
    try { if (fs.existsSync(filePath)) fs.unlinkSync(filePath); } catch (_) {}
    throw err;
  }

  const ext = path.extname(filePath).toLowerCase();
  const mimeType = MIME_TYPES[ext] || 'application/octet-stream';
  tunnelStore.set(id, { filePath, filename: safeName, mimeType, size: downloaded, createdAt: Date.now() });
  return {
    id,
    filePath,
    url: `${publicBase(req)}/tunnel?id=${id}`,
    filename: safeName,
    size: downloaded
  };
}

function runFfmpegConvert(inputPath, outputPath, ffmpegArgs) {
  return new Promise((resolve, reject) => {
    execFile('ffmpeg', ['-y', '-i', inputPath, ...ffmpegArgs, outputPath], { timeout: 180000, windowsHide: true }, (err) => {
      if (err) return reject(new HttpError(500, 'error.api.ffmpeg', 'FFmpeg 音訊/格式轉換失敗'));
      resolve();
    });
  });
}

async function tryThreadsCarouselOrPhoto(url, bodyOrMode, req, { onEvent, signal } = {}) {
  if (!THREADS_ANY_RE.test(url)) return null;
  const body = typeof bodyOrMode === 'object' && bodyOrMode ? bodyOrMode : { downloadMode: bodyOrMode || 'auto' };
  const downloadMode = pick(body.downloadMode, ENUMS.downloadMode, 'auto');
  const videoQuality = pick(body.videoQuality, ENUMS.videoQuality, '1080');

  let post = null;
  let shortcode = '';
  let hasAuth = false;
  try {
    if (onEvent) onEvent({ type: 'stage', message: '🔍 正在解析 Threads 貼文媒體...' });
    const res = await queryThreadsPost(url);
    post = res?.post || null;
    shortcode = res?.shortcode || '';
    hasAuth = Boolean(res?.hasAuth);
  } catch (_) {
    return null;
  }
  if (!post) {
    const usingBrowserCookies = IS_WIN && isOwner(req) && BROWSERS.has(String(body.cookieSource || ''));
    if (shortcode.length > 20 && !hasAuth && !usingBrowserCookies) {
      throw new HttpError(
        400,
        'error.api.threads.auth_required',
        '此 Threads 貼文為「私人帳號」或設有「年齡限制 (18+)」，請點右上角 ⚙️ 設定貼入 cookies.txt 即可解鎖下載！'
      );
    }
    return null;
  }
  const mediaList = extractThreadsMediaNodes(post, videoQuality);
  if (!mediaList.length) return null;

  const username = post.user?.username || 'threads';
  const code = post.code || shortcode || 'post';
  const captionSlug = String(post.caption?.text || '')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/[<>:"/\\|?*\x00-\x1F]/g, '')
    .slice(0, 45);
  const baseTitle = captionSlug ? `${captionSlug} (@${username})` : `threads_${username}_${code}`;

  // Multi-item carousel (when not extracting audio): return Cobalt picker with all photos & videos!
  if (mediaList.length > 1 && downloadMode === 'auto') {
    if (onEvent) onEvent({ type: 'stage', message: `📥 正在下載 Threads 多圖/影片組 (共 ${mediaList.length} 項)...` });
    const picker = [];
    for (let i = 0; i < mediaList.length; i += 1) {
      const item = mediaList[i];
      if (onEvent) {
        onEvent({ type: 'progress', percent: Math.round(((i + 1) / mediaList.length) * 100), speed: `項目 ${i + 1}/${mediaList.length}`, eta: '' });
      }
      const saved = await saveRemoteMediaToTunnel(item.url, `threads_${username}_${code}_${i + 1}${item.ext}`, req, { signal });
      picker.push({
        type: item.type === 'video' ? '影片' : '圖片',
        id: saved.id,
        filename: saved.filename,
        size: saved.size,
        url: saved.url,
        thumb: item.thumb
      });
    }
    return { status: 'picker', picker, engine: 'threads' };
  }

  // Single item (or audio/gif/mute extraction from first video in post)
  const targetMedia = downloadMode === 'audio' || downloadMode === 'gif' || downloadMode === 'mute'
    ? mediaList.find((m) => m.type === 'video')
    : mediaList[0];

  if (!targetMedia) {
    throw new HttpError(400, 'error.api.threads.no_video', '此 Threads 貼文只有圖片，無法轉為音訊或影片');
  }

  if (onEvent) onEvent({ type: 'stage', message: `⬇️ 正在從 Threads 高速下載${targetMedia.type === 'video' ? '高畫質影片' : '高畫質原圖'}...` });
  const saved = await saveRemoteMediaToTunnel(targetMedia.url, `${baseTitle}${targetMedia.ext}`, req, { onEvent, signal });

  // Optional FFmpeg post-processing for audio / mute / gif modes on Threads video
  if (targetMedia.type === 'video' && (downloadMode === 'audio' || downloadMode === 'mute' || downloadMode === 'gif')) {
    if (onEvent) onEvent({ type: 'stage', message: '🎬 正在使用 FFmpeg 轉換格式...' });
    let outExt = '.mp4';
    let ffArgs = [];
    if (downloadMode === 'audio') {
      const af = pick(body.audioFormat, ENUMS.audioFormat, 'mp3');
      const ab = pick(body.audioBitrate, ENUMS.audioBitrate, '320');
      const mapExt = { mp3: '.mp3', best: '.m4a', wav: '.wav', ogg: '.ogg', opus: '.opus' };
      const mapCodec = {
        mp3: ['-vn', '-c:a', 'libmp3lame', '-b:a', `${ab}k`],
        best: ['-vn', '-c:a', 'aac', '-b:a', `${ab}k`],
        wav: ['-vn', '-c:a', 'pcm_s16le'],
        ogg: ['-vn', '-c:a', 'libvorbis', '-b:a', `${ab}k`],
        opus: ['-vn', '-c:a', 'libopus', '-b:a', `${ab}k`]
      };
      outExt = mapExt[af];
      ffArgs = mapCodec[af];
    } else if (downloadMode === 'mute') {
      outExt = '.mp4';
      ffArgs = ['-an', '-c:v', 'copy', '-movflags', '+faststart'];
    } else if (downloadMode === 'gif') {
      outExt = '.gif';
      ffArgs = ['-vf', 'fps=15,scale=480:-1:flags=lanczos'];
    }

    const newFilename = `${baseTitle}${outExt}`;
    const newFilePath = path.join(DOWNLOAD_DIR, `${saved.id}_${newFilename}`);
    await runFfmpegConvert(saved.filePath, newFilePath, ffArgs);
    try { if (newFilePath !== saved.filePath && fs.existsSync(saved.filePath)) fs.unlinkSync(saved.filePath); } catch (_) {}
    const stat = fs.statSync(newFilePath);
    tunnelStore.set(saved.id, {
      filePath: newFilePath,
      filename: newFilename,
      mimeType: MIME_TYPES[outExt] || 'application/octet-stream',
      size: stat.size,
      createdAt: Date.now()
    });
    return {
      status: 'tunnel',
      id: saved.id,
      url: saved.url,
      filename: newFilename,
      size: stat.size,
      engine: 'threads'
    };
  }

  return {
    status: 'tunnel',
    id: saved.id,
    url: saved.url,
    filename: saved.filename,
    size: saved.size,
    engine: 'threads'
  };
}

// ---------------------------------------------------------------------------
// Native Instagram helper (Reels, Posts, 10-item Carousels, /share/ links, 18+ & Private via cookies.txt)
// ---------------------------------------------------------------------------
const INSTAGRAM_POST_RE = /^https?:\/\/(?:www\.)?(?:instagram\.com|ddinstagram\.com|kkinstagram\.com|eeinstagram\.com|vxinstagram\.com|instafix\.net)(?:\/(?!share\/)[^/?#]+)?\/(?:p|tv|reels?)\/([\w-]+)/i;
const INSTAGRAM_ANY_RE = /^https?:\/\/(?:www\.)?(?:instagram\.com|ddinstagram\.com|kkinstagram\.com|eeinstagram\.com|vxinstagram\.com|instafix\.net)\//i;
const INSTAGRAM_SHARE_RE = /^https?:\/\/(?:www\.)?instagram\.com\/share\//i;

function normalizeSocialUrlForFallback(rawUrl) {
  const afterTwitter = normalizeTwitterUrlForFallback(rawUrl);
  try {
    const parsed = new URL(afterTwitter);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, '');
    if (['ddinstagram.com', 'kkinstagram.com', 'eeinstagram.com', 'vxinstagram.com', 'instafix.net'].includes(host)) {
      parsed.hostname = 'www.instagram.com';
      return parsed.href;
    }
  } catch (_) {}
  return afterTwitter;
}

async function queryInstagramPost(rawUrl, { signal } = {}) {
  const auth = readCookiesForDomains(['instagram.com', 'threads.com']);
  let targetUrl = normalizeSocialUrlForFallback(rawUrl);
  let m = targetUrl.match(INSTAGRAM_POST_RE);

  // Resolve mobile /share/... shortlinks via manual redirect
  if (!m && INSTAGRAM_SHARE_RE.test(targetUrl)) {
    try {
      const shareHeaders = {
        'User-Agent': 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
      };
      if (auth.cookieHeader) shareHeaders.Cookie = auth.cookieHeader;
      const r = await fetch(targetUrl, {
        redirect: 'manual',
        headers: shareHeaders,
        signal: signal || AbortSignal.timeout(8000)
      });
      const loc = r.headers.get('location');
      if (loc) {
        targetUrl = await validateMediaUrl(new URL(loc, 'https://www.instagram.com').href);
        m = targetUrl.match(INSTAGRAM_POST_RE);
      }
    } catch (err) {
      if (signal?.aborted) throw new HttpError(499, 'error.api.cancelled', '已取消下載');
    }
  }

  if (!m) return { post: null, shortcode: '', restricted: false, hasAuth: auth.hasSession };
  const shortcode = m[1];
  const mediaId = threadsShortcodeToPk(shortcode);
  const webUa = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36';

  // Layer 1: Authenticated Instagram v1 media info API (unlocks 18+ age-gated, private followed posts & carousels)
  if (auth.hasSession) {
    try {
      const v1Headers = {
        'Accept': '*/*',
        'Origin': 'https://www.instagram.com',
        'Referer': `https://www.instagram.com/p/${shortcode}/`,
        'User-Agent': webUa,
        'Cookie': auth.cookieHeader,
        'X-ASBD-ID': '129477',
        'X-IG-App-ID': '936619743392459',
        'X-Requested-With': 'XMLHttpRequest'
      };
      if (auth.map.csrftoken) v1Headers['X-CSRFToken'] = auth.map.csrftoken;
      const v1Resp = await fetch(`https://www.instagram.com/api/v1/media/${mediaId}/info/`, {
        headers: v1Headers,
        signal: signal || AbortSignal.timeout(12000)
      });
      if (v1Resp.ok) {
        const v1Data = await v1Resp.json();
        if (Array.isArray(v1Data?.items) && v1Data.items[0]) {
          return { post: v1Data.items[0], shortcode, restricted: false, hasAuth: true };
        }
      }
    } catch (err) {
      if (signal?.aborted) throw new HttpError(499, 'error.api.cancelled', '已取消下載');
    }
  }

  // Layer 2: Unauthenticated PolarisLoggedOutDesktopWWWPostRootContentQuery (works without login or curl-cffi!)
  let restricted = false;
  try {
    const rulingResp = await fetch(
      `https://www.instagram.com/api/v1/web/get_ruling_for_content/?content_type=MEDIA&target_id=${mediaId}`,
      {
        headers: {
          'User-Agent': webUa,
          'X-ASBD-ID': '129477',
          'X-IG-App-ID': '936619743392459',
          'X-Requested-With': 'XMLHttpRequest'
        },
        signal: signal || AbortSignal.timeout(8000)
      }
    );
    const setCookies = typeof rulingResp.headers.getSetCookie === 'function' ? rulingResp.headers.getSetCookie() : [];
    const cookiePairs = setCookies.map((c) => c.split(';')[0]).filter(Boolean);
    const csrf = cookiePairs.find((c) => c.startsWith('csrftoken='))?.split('=')[1] || auth.map.csrftoken || '1';
    const rulingJson = await rulingResp.json().catch(() => ({}));
    const rulingText = `${rulingJson?.title || ''} ${rulingJson?.description || ''}`;
    if (/restricted video|18 years old|age/i.test(rulingText)) {
      restricted = true;
    }

    const gqlHeaders = {
      'Accept': '*/*',
      'Content-Type': 'application/x-www-form-urlencoded',
      'Origin': 'https://www.instagram.com',
      'Referer': `https://www.instagram.com/p/${shortcode}/`,
      'Sec-Fetch-Dest': 'empty',
      'Sec-Fetch-Mode': 'cors',
      'Sec-Fetch-Site': 'same-origin',
      'User-Agent': webUa,
      'X-ASBD-ID': '129477',
      'X-CSRFToken': csrf,
      'X-FB-Friendly-Name': 'PolarisLoggedOutDesktopWWWPostRootContentQuery',
      'X-FB-LSD': '1',
      'X-IG-App-ID': '936619743392459',
      'X-Requested-With': 'XMLHttpRequest'
    };
    const combinedCookies = [auth.cookieHeader, cookiePairs.join('; ')].filter(Boolean).join('; ');
    if (combinedCookies) gqlHeaders.Cookie = combinedCookies;

    const gqlBody = new URL(
      `http://localhost/?lsd=1&fb_api_caller_class=RelayModern&fb_api_req_friendly_name=PolarisLoggedOutDesktopWWWPostRootContentQuery&server_timestamps=true&variables=${encodeURIComponent(JSON.stringify({ media_id: mediaId }))}&doc_id=27130156389949648`
    ).searchParams.toString();

    const gqlResp = await fetch('https://www.instagram.com/api/graphql', {
      method: 'POST',
      headers: gqlHeaders,
      body: gqlBody,
      signal: signal || AbortSignal.timeout(12000)
    });
    if (gqlResp.ok) {
      const gqlData = await gqlResp.json();
      const prod = gqlData?.data?.xig_polaris_media?.if_not_gated_logged_out;
      if (prod) {
        return { post: prod, shortcode, restricted: false, hasAuth: auth.hasSession };
      }
      if (gqlData?.data?.xig_polaris_media && !prod) {
        restricted = true;
      }
    }
  } catch (err) {
    if (signal?.aborted) throw new HttpError(499, 'error.api.cancelled', '已取消下載');
  }

  // Layer 3: SSR HTML data-sjs fallback
  try {
    const pageHeaders = {
      'User-Agent': webUa,
      'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Sec-Fetch-Dest': 'document',
      'Sec-Fetch-Mode': 'navigate',
      'Sec-Fetch-Site': 'none'
    };
    if (auth.cookieHeader) pageHeaders.Cookie = auth.cookieHeader;
    const pageResp = await fetch(`https://www.instagram.com/p/${shortcode}/`, {
      headers: pageHeaders,
      signal: signal || AbortSignal.timeout(10000)
    });
    if (pageResp.ok) {
      const html = await pageResp.text();
      const sjsPost = findMetaPostInHtml(html, shortcode);
      if (sjsPost) return { post: sjsPost, shortcode, restricted: false, hasAuth: auth.hasSession };
    }
  } catch (err) {
    if (signal?.aborted) throw new HttpError(499, 'error.api.cancelled', '已取消下載');
  }

  return { post: null, shortcode, restricted, hasAuth: auth.hasSession };
}

async function tryInstagramMedia(url, bodyOrMode, req, { onEvent, signal } = {}) {
  if (!INSTAGRAM_ANY_RE.test(url)) return null;
  const body = typeof bodyOrMode === 'object' && bodyOrMode ? bodyOrMode : { downloadMode: bodyOrMode || 'auto' };
  const downloadMode = pick(body.downloadMode, ENUMS.downloadMode, 'auto');
  const videoQuality = pick(body.videoQuality, ENUMS.videoQuality, '1080');

  if (onEvent) onEvent({ type: 'stage', message: '🔍 正在解析 Instagram 貼文與高畫質媒體...' });
  const { post, shortcode, restricted, hasAuth } = await queryInstagramPost(url, { signal });

  if (!post) {
    const usingBrowserCookies = IS_WIN && isOwner(req) && BROWSERS.has(String(body.cookieSource || ''));
    if ((restricted || shortcode.length > 28) && !hasAuth && !usingBrowserCookies) {
      throw new HttpError(
        400,
        'error.api.instagram.auth_required',
        '此 IG 貼文設有「年齡限制 (18+)」或為「私人帳號」，請點右上角 ⚙️ 設定貼入 cookies.txt 即可解鎖下載！'
      );
    }
    return null;
  }

  const mediaList = extractThreadsMediaNodes(post, videoQuality);
  if (!mediaList.length) return null;

  const username = post.user?.username || post.owner?.username || 'instagram';
  const code = post.code || post.shortcode || shortcode || 'post';
  const rawCaption = post.caption?.text || post.edge_media_to_caption?.edges?.[0]?.node?.text || '';
  const captionSlug = String(rawCaption)
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/[<>:"/\\|?*\x00-\x1F]/g, '')
    .slice(0, 45);
  const baseTitle = captionSlug ? `${captionSlug} (@${username})` : `ig_${username}_${code}`;

  if (mediaList.length > 1 && downloadMode === 'auto') {
    if (onEvent) onEvent({ type: 'stage', message: `📥 正在下載 IG 多圖/影片輪播 (共 ${mediaList.length} 項)...` });
    const picker = [];
    for (let i = 0; i < mediaList.length; i += 1) {
      const item = mediaList[i];
      if (onEvent) {
        onEvent({ type: 'progress', percent: Math.round(((i + 1) / mediaList.length) * 100), speed: `項目 ${i + 1}/${mediaList.length}`, eta: '' });
      }
      const saved = await saveRemoteMediaToTunnel(
        item.url,
        `ig_${username}_${code}_${i + 1}${item.ext}`,
        req,
        { signal, referer: 'https://www.instagram.com/', sourceName: 'Instagram', errorCode: 'error.api.instagram.cdn' }
      );
      picker.push({
        type: item.type === 'video' ? '影片' : '圖片',
        id: saved.id,
        filename: saved.filename,
        size: saved.size,
        url: saved.url,
        thumb: item.thumb
      });
    }
    return { status: 'picker', picker, engine: 'ig-native' };
  }

  const targetMedia = downloadMode === 'audio' || downloadMode === 'gif' || downloadMode === 'mute'
    ? mediaList.find((m) => m.type === 'video')
    : mediaList[0];

  if (!targetMedia) {
    throw new HttpError(400, 'error.api.instagram.no_video', '此 IG 貼文只有圖片，無法轉為音訊或影片');
  }

  if (onEvent) onEvent({ type: 'stage', message: `⬇️ 正在從 Instagram 高速下載${targetMedia.type === 'video' ? '高畫質影片' : '高畫質原圖'}...` });
  const saved = await saveRemoteMediaToTunnel(
    targetMedia.url,
    `${baseTitle}${targetMedia.ext}`,
    req,
    { onEvent, signal, referer: 'https://www.instagram.com/', sourceName: 'Instagram', errorCode: 'error.api.instagram.cdn' }
  );

  if (targetMedia.type === 'video' && (downloadMode === 'audio' || downloadMode === 'mute' || downloadMode === 'gif')) {
    if (onEvent) onEvent({ type: 'stage', message: '🎬 正在使用 FFmpeg 轉換格式...' });
    let outExt = '.mp4';
    let ffArgs = [];
    if (downloadMode === 'audio') {
      const af = pick(body.audioFormat, ENUMS.audioFormat, 'mp3');
      const ab = pick(body.audioBitrate, ENUMS.audioBitrate, '320');
      const mapExt = { mp3: '.mp3', best: '.m4a', wav: '.wav', ogg: '.ogg', opus: '.opus' };
      const mapCodec = {
        mp3: ['-vn', '-c:a', 'libmp3lame', '-b:a', `${ab}k`],
        best: ['-vn', '-c:a', 'aac', '-b:a', `${ab}k`],
        wav: ['-vn', '-c:a', 'pcm_s16le'],
        ogg: ['-vn', '-c:a', 'libvorbis', '-b:a', `${ab}k`],
        opus: ['-vn', '-c:a', 'libopus', '-b:a', `${ab}k`]
      };
      outExt = mapExt[af];
      ffArgs = mapCodec[af];
    } else if (downloadMode === 'mute') {
      outExt = '.mp4';
      ffArgs = ['-an', '-c:v', 'copy', '-movflags', '+faststart'];
    } else if (downloadMode === 'gif') {
      outExt = '.gif';
      ffArgs = ['-vf', 'fps=15,scale=480:-1:flags=lanczos'];
    }

    const newFilename = `${baseTitle}${outExt}`;
    const newFilePath = path.join(DOWNLOAD_DIR, `${saved.id}_${newFilename}`);
    await runFfmpegConvert(saved.filePath, newFilePath, ffArgs);
    try { if (newFilePath !== saved.filePath && fs.existsSync(saved.filePath)) fs.unlinkSync(saved.filePath); } catch (_) {}
    const stat = fs.statSync(newFilePath);
    tunnelStore.set(saved.id, {
      filePath: newFilePath,
      filename: newFilename,
      mimeType: MIME_TYPES[outExt] || 'application/octet-stream',
      size: stat.size,
      createdAt: Date.now()
    });
    return {
      status: 'tunnel',
      id: saved.id,
      url: saved.url,
      filename: newFilename,
      size: stat.size,
      engine: 'ig-native'
    };
  }

  return {
    status: 'tunnel',
    id: saved.id,
    url: saved.url,
    filename: saved.filename,
    size: saved.size,
    engine: 'ig-native'
  };
}

// ---------------------------------------------------------------------------
// Native X (Twitter) 3-layer unauthenticated helper (FxTwitter -> VxTwitter -> Syndication)
// Supports videos, NSFW/age-gated clips, 4-photo/video carousels, GIFs, quote posts & t.co links
// ---------------------------------------------------------------------------
const TWITTER_STATUS_RE = /^https?:\/\/(?:(?:www|mobile|m)\.)?(?:x\.com|twitter\.com|fxtwitter\.com|vxtwitter\.com|fixupx\.com|fixvx\.com|twittpr\.com)\/(?:([^/?#]+)\/status(?:es)?\/|i\/(?:web\/)?status\/)(\d+)/i;
const TWITTER_ANY_RE = /^https?:\/\/(?:(?:www|mobile|m)\.)?(?:x\.com|twitter\.com|fxtwitter\.com|vxtwitter\.com|fixupx\.com|fixvx\.com|twittpr\.com|t\.co)\//i;
const TWITTER_TCO_RE = /^https?:\/\/t\.co\/[A-Za-z0-9]+/i;

function normalizeTwitterUrlForFallback(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase().replace(/^(?:www|mobile|m)\./, '');
    if (['twitter.com', 'fxtwitter.com', 'vxtwitter.com', 'fixupx.com', 'fixvx.com', 'twittpr.com'].includes(host)) {
      parsed.hostname = 'x.com';
      return parsed.href;
    }
  } catch (_) {}
  return rawUrl;
}

function fetchJsonWithSignal(apiUrl, timeoutMs, externalSignal) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      clearTimeout(timer);
      return Promise.reject(new HttpError(499, 'error.api.cancelled', '已取消下載'));
    }
    externalSignal.addEventListener('abort', onExternalAbort, { once: true });
  }
  return fetch(apiUrl, {
    headers: {
      'Accept': 'application/json',
      'User-Agent': 'CobaltMediaDownloader/2.0 (+https://github.com/a9181873/cobalt-downloader)'
    },
    signal: controller.signal
  }).then(async (resp) => {
    if (!resp.ok) return null;
    return resp.json();
  }).finally(() => {
    clearTimeout(timer);
    if (externalSignal) externalSignal.removeEventListener('abort', onExternalAbort);
  });
}

async function resolveTwitterUrl(rawUrl, signal) {
  let current = rawUrl;
  for (let hop = 0; hop < 2 && TWITTER_TCO_RE.test(current); hop += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const onAbort = () => controller.abort();
    if (signal) {
      if (signal.aborted) {
        clearTimeout(timer);
        throw new HttpError(499, 'error.api.cancelled', '已取消下載');
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }
    try {
      const resp = await fetch(current, {
        redirect: 'manual',
        headers: {
          'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36'
        },
        signal: controller.signal
      });
      const loc = resp.headers.get('location');
      if (!loc) break;
      const nextHref = new URL(loc, current).href;
      current = await validateMediaUrl(nextHref);
    } finally {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
    }
  }
  return current;
}

function toOrigTwimgPhoto(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl) return '';
  try {
    const parsed = new URL(rawUrl);
    if (parsed.hostname.toLowerCase() === 'pbs.twimg.com' && parsed.pathname.startsWith('/media/')) {
      parsed.searchParams.set('name', 'orig');
      return parsed.href;
    }
  } catch (_) {}
  return rawUrl;
}

function detectTwitterPhotoExt(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    const fmt = (parsed.searchParams.get('format') || '').toLowerCase();
    if (fmt === 'png') return '.png';
    if (fmt === 'webp') return '.webp';
    const ext = path.extname(parsed.pathname).toLowerCase();
    if (['.png', '.webp', '.jpg', '.jpeg'].includes(ext)) return ext === '.jpeg' ? '.jpg' : ext;
  } catch (_) {}
  return '.jpg';
}

function pickBestTwitterVideoUrl(variants, fallbackUrl, videoQuality = 'max') {
  const candidates = [];
  for (const v of Array.isArray(variants) ? variants : []) {
    const u = typeof v?.url === 'string' ? v.url : '';
    if (!u) continue;
    const isMp4 = v.content_type === 'video/mp4' || v.container === 'mp4' || /\.mp4(?:$|\?)/i.test(u);
    if (!isMp4 || /\.m3u8(?:$|\?)/i.test(u)) continue;
    let width = Number(v.width) || 0;
    let height = Number(v.height) || 0;
    if (!width || !height) {
      const dimMatch = /\/(\d{2,5})x(\d{2,5})\//.exec(u);
      if (dimMatch) {
        width = Number(dimMatch[1]);
        height = Number(dimMatch[2]);
      }
    }
    const shortSide = width > 0 && height > 0 ? Math.min(width, height) : 0;
    const pixels = width * height;
    const bitrate = Number(v.bitrate) || 0;
    candidates.push({ url: u, shortSide, pixels, bitrate });
  }

  if (!candidates.length) {
    return typeof fallbackUrl === 'string' && /^https?:\/\//i.test(fallbackUrl) && !/\.m3u8(?:$|\?)/i.test(fallbackUrl)
      ? fallbackUrl
      : '';
  }

  candidates.sort((a, b) => (b.shortSide - a.shortSide) || (b.bitrate - a.bitrate) || (b.pixels - a.pixels));
  if (videoQuality !== 'max') {
    const cap = Number(videoQuality) || 1080;
    const withinCap = candidates.filter((c) => c.shortSide > 0 && c.shortSide <= cap);
    if (withinCap.length) return withinCap[0].url;
    if (candidates.some((c) => c.shortSide > 0)) return candidates[candidates.length - 1].url;
  }
  return candidates[0].url;
}

async function queryTwitterPost(rawUrl, { signal } = {}) {
  const resolvedUrl = await resolveTwitterUrl(rawUrl, signal);
  const match = resolvedUrl.match(TWITTER_STATUS_RE);
  if (!match) return null;
  const urlScreenName = match[1] || '';
  const tweetId = match[2];

  // Layer 1: FxTwitter public JSON API (handles NSFW/age-gated, variants, photos, GIFs & quotes)
  try {
    const fx = await fetchJsonWithSignal(`https://api.fxtwitter.com/i/status/${tweetId}`, 9000, signal);
    const tweet = fx?.code === 200 ? fx.tweet : null;
    if (tweet) {
      const mediaObj = (tweet.media?.all?.length ? tweet.media : null) ||
        (tweet.quote?.media?.all?.length ? tweet.quote.media : null);
      if (mediaObj?.all?.length) {
        const media = [];
        for (const item of mediaObj.all) {
          if (item.type === 'video' || item.type === 'gif') {
            const isGif = item.type === 'gif' || /\/tweet_video\//i.test(item.url || '');
            const variants = item.variants || item.formats || [];
            const bestUrl = pickBestTwitterVideoUrl(variants, item.url, 'max');
            if (bestUrl) {
              media.push({
                type: isGif ? 'gif' : 'video',
                url: bestUrl,
                variants,
                thumb: item.thumbnail_url || '',
                ext: '.mp4',
                duration: Number(item.duration) || 0
              });
            }
          } else if (item.type === 'photo' && item.url) {
            media.push({
              type: 'photo',
              url: toOrigTwimgPhoto(item.url),
              variants: [],
              thumb: item.url,
              ext: detectTwitterPhotoExt(item.url),
              duration: 0
            });
          }
        }
        if (media.length) {
          return {
            id: tweetId,
            username: tweet.author?.screen_name || urlScreenName || 'x',
            authorName: tweet.author?.name || tweet.author?.screen_name || 'X',
            text: String(tweet.text || ''),
            media
          };
        }
      }
    }
  } catch (err) {
    if (signal?.aborted || err?.statusCode === 499) throw err;
  }

  // Layer 2: VxTwitter (BetterTwitFix) independent public JSON API
  try {
    const vx = await fetchJsonWithSignal(`https://api.vxtwitter.com/i/status/${tweetId}`, 9000, signal);
    const extList = Array.isArray(vx?.media_extended) && vx.media_extended.length
      ? vx.media_extended
      : (Array.isArray(vx?.qrt?.media_extended) ? vx.qrt.media_extended : []);
    if (extList.length) {
      const media = [];
      for (const item of extList) {
        if ((item.type === 'video' || item.type === 'gif') && item.url) {
          const isGif = item.type === 'gif' || /\/tweet_video\//i.test(item.url);
          media.push({
            type: isGif ? 'gif' : 'video',
            url: item.url,
            variants: [{ url: item.url, bitrate: 0, width: item.size?.width, height: item.size?.height }],
            thumb: item.thumbnail_url || '',
            ext: '.mp4',
            duration: (Number(item.duration_millis) || 0) / 1000
          });
        } else if ((item.type === 'image' || item.type === 'photo') && item.url) {
          media.push({
            type: 'photo',
            url: toOrigTwimgPhoto(item.url),
            variants: [],
            thumb: item.url,
            ext: detectTwitterPhotoExt(item.url),
            duration: 0
          });
        }
      }
      if (media.length) {
        return {
          id: tweetId,
          username: vx.user_screen_name || urlScreenName || 'x',
          authorName: vx.user_name || vx.user_screen_name || 'X',
          text: String(vx.text || ''),
          media
        };
      }
    }
  } catch (err) {
    if (signal?.aborted || err?.statusCode === 499) throw err;
  }

  // Layer 3: Official Twitter Syndication widget endpoint (zero third-party dependency)
  try {
    const token = ((Number(tweetId) / 1e15) * Math.PI).toString(36).replace(/(0+|\.)/g, '');
    const syn = await fetchJsonWithSignal(
      `https://cdn.syndication.twimg.com/tweet-result?id=${tweetId}&lang=en&token=${token}`,
      9000,
      signal
    );
    if (syn && syn.__typename === 'Tweet') {
      const details = Array.isArray(syn.mediaDetails) && syn.mediaDetails.length
        ? syn.mediaDetails
        : (Array.isArray(syn.quoted_tweet?.mediaDetails) ? syn.quoted_tweet.mediaDetails : []);
      if (details.length) {
        const media = [];
        for (const item of details) {
          if (item.type === 'video' || item.type === 'animated_gif') {
            const variants = item.video_info?.variants || [];
            const bestUrl = pickBestTwitterVideoUrl(variants, '', 'max');
            if (bestUrl) {
              media.push({
                type: item.type === 'animated_gif' ? 'gif' : 'video',
                url: bestUrl,
                variants,
                thumb: item.media_url_https || '',
                ext: '.mp4',
                duration: (Number(item.video_info?.duration_millis) || 0) / 1000
              });
            }
          } else if (item.type === 'photo' && item.media_url_https) {
            media.push({
              type: 'photo',
              url: toOrigTwimgPhoto(item.media_url_https),
              variants: [],
              thumb: item.media_url_https,
              ext: detectTwitterPhotoExt(item.media_url_https),
              duration: 0
            });
          }
        }
        if (media.length) {
          return {
            id: tweetId,
            username: syn.user?.screen_name || urlScreenName || 'x',
            authorName: syn.user?.name || syn.user?.screen_name || 'X',
            text: String(syn.text || ''),
            media
          };
        }
      }
    }
  } catch (err) {
    if (signal?.aborted || err?.statusCode === 499) throw err;
  }

  return null;
}

async function tryTwitterMedia(url, bodyOrMode, req, { onEvent, signal } = {}) {
  if (!TWITTER_ANY_RE.test(url)) return null;
  const body = typeof bodyOrMode === 'object' && bodyOrMode ? bodyOrMode : { downloadMode: bodyOrMode || 'auto' };
  const downloadMode = pick(body.downloadMode, ENUMS.downloadMode, 'auto');
  const videoQuality = pick(body.videoQuality, ENUMS.videoQuality, '1080');

  let post;
  try {
    if (onEvent) onEvent({ type: 'stage', message: '🔍 正在透過多層免登入通道解析 X (Twitter) 貼文...' });
    post = await queryTwitterPost(url, { signal });
  } catch (err) {
    if (signal?.aborted || err?.statusCode === 499) throw err;
    return null;
  }
  if (!post || !post.media.length) return null;

  const username = post.username || 'x';
  const cleanText = post.text
    .replace(/https?:\/\/t\.co\/\S+/gi, '')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/[<>:"/\\|?*\x00-\x1F]/g, '')
    .slice(0, 45);
  const baseTitle = cleanText ? `${cleanText} (@${username})` : `x_${username}_${post.id}`;

  const resolveItemUrl = (item) => (
    item.type === 'video' || item.type === 'gif'
      ? pickBestTwitterVideoUrl(item.variants, item.url, videoQuality) || item.url
      : item.url
  );

  // Multi-media carousel (2-4 photos/videos): return Cobalt picker
  if (post.media.length > 1 && downloadMode === 'auto') {
    if (onEvent) onEvent({ type: 'stage', message: `📥 正在下載 X 多圖/影片貼文 (共 ${post.media.length} 項)...` });
    const picker = [];
    for (let i = 0; i < post.media.length; i += 1) {
      const item = post.media[i];
      if (onEvent) {
        onEvent({ type: 'progress', percent: Math.round(((i + 1) / post.media.length) * 100), speed: `項目 ${i + 1}/${post.media.length}`, eta: '' });
      }
      const saved = await saveRemoteMediaToTunnel(
        resolveItemUrl(item),
        `x_${username}_${post.id}_${i + 1}${item.ext}`,
        req,
        { signal, referer: 'https://x.com/', sourceName: 'X (Twitter)', errorCode: 'error.api.twitter.cdn' }
      );
      picker.push({
        type: item.type === 'photo' ? '圖片' : '影片',
        id: saved.id,
        filename: saved.filename,
        size: saved.size,
        url: saved.url,
        thumb: item.thumb
      });
    }
    return { status: 'picker', picker, engine: 'x-native' };
  }

  let targetMedia = post.media[0];
  if (downloadMode === 'audio') {
    targetMedia = post.media.find((m) => m.type === 'video');
    if (!targetMedia) {
      throw new HttpError(400, 'error.api.twitter.no_audio', '此 X (Twitter) 貼文僅含圖片或無聲 GIF，無法轉為音訊');
    }
  } else if (downloadMode === 'mute' || downloadMode === 'gif') {
    targetMedia = post.media.find((m) => m.type === 'video' || m.type === 'gif');
    if (!targetMedia) {
      throw new HttpError(400, 'error.api.twitter.no_video', '此 X (Twitter) 貼文只有圖片，無法轉為影片或動圖');
    }
  }

  const targetUrl = resolveItemUrl(targetMedia);
  const label = targetMedia.type === 'photo' ? '高畫質原圖' : (targetMedia.type === 'gif' ? '動圖短片' : '高畫質影片');
  if (onEvent) onEvent({ type: 'stage', message: `⬇️ 正在從 X (Twitter) 高速下載${label}...` });
  const saved = await saveRemoteMediaToTunnel(
    targetUrl,
    `${baseTitle}${targetMedia.ext}`,
    req,
    { onEvent, signal, referer: 'https://x.com/', sourceName: 'X (Twitter)', errorCode: 'error.api.twitter.cdn' }
  );

  if ((targetMedia.type === 'video' || targetMedia.type === 'gif') &&
      (downloadMode === 'audio' || downloadMode === 'mute' || downloadMode === 'gif')) {
    if (onEvent) onEvent({ type: 'stage', message: '🎬 正在使用 FFmpeg 轉換格式...' });
    let outExt = '.mp4';
    let ffArgs = [];
    if (downloadMode === 'audio') {
      const af = pick(body.audioFormat, ENUMS.audioFormat, 'mp3');
      const ab = pick(body.audioBitrate, ENUMS.audioBitrate, '320');
      const mapExt = { mp3: '.mp3', best: '.m4a', wav: '.wav', ogg: '.ogg', opus: '.opus' };
      const mapCodec = {
        mp3: ['-vn', '-c:a', 'libmp3lame', '-b:a', `${ab}k`],
        best: ['-vn', '-c:a', 'aac', '-b:a', `${ab}k`],
        wav: ['-vn', '-c:a', 'pcm_s16le'],
        ogg: ['-vn', '-c:a', 'libvorbis', '-b:a', `${ab}k`],
        opus: ['-vn', '-c:a', 'libopus', '-b:a', `${ab}k`]
      };
      outExt = mapExt[af];
      ffArgs = mapCodec[af];
    } else if (downloadMode === 'mute') {
      outExt = '.mp4';
      ffArgs = ['-an', '-c:v', 'copy', '-movflags', '+faststart'];
    } else if (downloadMode === 'gif') {
      outExt = '.gif';
      ffArgs = ['-vf', 'fps=15,scale=480:-1:flags=lanczos'];
    }

    const newFilename = `${baseTitle}${outExt}`;
    const newFilePath = path.join(DOWNLOAD_DIR, `${saved.id}_${newFilename}`);
    await runFfmpegConvert(saved.filePath, newFilePath, ffArgs);
    try { if (newFilePath !== saved.filePath && fs.existsSync(saved.filePath)) fs.unlinkSync(saved.filePath); } catch (_) {}
    const stat = fs.statSync(newFilePath);
    tunnelStore.set(saved.id, {
      filePath: newFilePath,
      filename: newFilename,
      mimeType: MIME_TYPES[outExt] || 'application/octet-stream',
      size: stat.size,
      createdAt: Date.now()
    });
    return {
      status: 'tunnel',
      id: saved.id,
      url: saved.url,
      filename: newFilename,
      size: stat.size,
      engine: 'x-native'
    };
  }

  return {
    status: 'tunnel',
    id: saved.id,
    url: saved.url,
    filename: saved.filename,
    size: saved.size,
    engine: 'x-native'
  };
}

function killProcessTree(child) {
  if (!child || child.exitCode !== null) return;
  try {
    if (IS_WIN && child.pid) {
      execFile('taskkill', ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true }, () => {});
    } else {
      child.kill('SIGTERM');
    }
  } catch (_) {}
}

function runYtDlpExec(args, { timeout, maxBuffer }) {
  return new Promise((resolve, reject) => {
    execFile(PYTHON_BIN, args, { timeout, maxBuffer, windowsHide: true, env: SUBPROCESS_ENV }, (err, stdout, stderr) => {
      if (err) {
        const lines = String(stderr || err.message || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        const errorLine = [...lines].reverse().find((l) => l.startsWith('ERROR')) || lines.pop() || '';
        const message = err.killed
          ? '處理逾時，影片可能太長或網路太慢'
          : (errorLine.replace(/^ERROR:\s*/, '').slice(0, 300) || '無法解析或下載此連結');
        return reject(new HttpError(400, 'error.api.fetch.fail', message));
      }
      resolve({ stdout: String(stdout), stderr: String(stderr) });
    });
  });
}

async function fetchMediaPreview(url, cookieSource, owner) {
  if (THREADS_ANY_RE.test(url)) {
    try {
      const { post } = await queryThreadsPost(url);
      if (post) {
        const nodes = extractThreadsMediaNodes(post);
        const caption = String(post.caption?.text || '').replace(/\s+/g, ' ').trim();
        const username = post.user?.username ? `@${post.user.username}` : '';
        return {
          title: caption.slice(0, 200) || `Threads 貼文 ${username}`,
          uploader: String(post.user?.full_name || username || 'Threads').slice(0, 120),
          duration: Math.round(nodes[0]?.duration || 0),
          thumbnail: nodes[0]?.thumb || '',
          extractor: nodes.length > 1 ? `Threads (${nodes.length} 個媒體)` : 'Threads'
        };
      }
    } catch (_) {}
  }
  if (INSTAGRAM_ANY_RE.test(url)) {
    try {
      const { post } = await queryInstagramPost(url);
      if (post) {
        const nodes = extractThreadsMediaNodes(post);
        const rawCaption = post.caption?.text || post.edge_media_to_caption?.edges?.[0]?.node?.text || '';
        const caption = String(rawCaption).replace(/\s+/g, ' ').trim();
        const uname = post.user?.username || post.owner?.username || '';
        const handle = uname ? `@${uname}` : '';
        return {
          title: caption.slice(0, 200) || `Instagram 貼文 ${handle}`,
          uploader: String(post.user?.full_name || handle || 'Instagram').slice(0, 120),
          duration: Math.round(nodes[0]?.duration || 0),
          thumbnail: nodes[0]?.thumb || '',
          extractor: nodes.length > 1 ? `Instagram (${nodes.length} 個媒體)` : 'Instagram'
        };
      }
    } catch (_) {}
  }
  if (TWITTER_ANY_RE.test(url)) {
    try {
      const post = await queryTwitterPost(url);
      if (post && post.media.length) {
        const caption = post.text.replace(/https?:\/\/t\.co\/\S+/gi, '').replace(/\s+/g, ' ').trim();
        const handle = post.username ? `@${post.username}` : 'X';
        return {
          title: caption.slice(0, 200) || `X 貼文 ${handle}`,
          uploader: String(post.authorName || handle).slice(0, 120),
          duration: Math.round(post.media[0]?.duration || 0),
          thumbnail: post.media[0]?.thumb || '',
          extractor: post.media.length > 1 ? `X (${post.media.length} 個媒體)` : 'X (Twitter)'
        };
      }
    } catch (_) {}
  }
  const fallbackUrl = normalizeSocialUrlForFallback(url);
  const args = [...baseYtDlpArgs(), ...cookieArgs(cookieSource, owner), '--dump-single-json', '--', fallbackUrl];
  const { stdout } = await runYtDlpExec(args, { timeout: 25000, maxBuffer: 32 * 1024 * 1024 });
  let info;
  try {
    info = JSON.parse(stdout);
  } catch (_) {
    throw new HttpError(400, 'error.api.preview', '解析媒體資訊失敗');
  }
  const thumb = typeof info.thumbnail === 'string' && /^https?:\/\//i.test(info.thumbnail) ? info.thumbnail : '';
  return {
    title: String(info.title || '未命名媒體').slice(0, 300),
    uploader: String(info.uploader || info.channel || '').slice(0, 120),
    duration: Number(info.duration) || 0,
    thumbnail: thumb,
    extractor: String(info.extractor_key || info.extractor || 'Media').slice(0, 60)
  };
}

function removeJobFiles(id, keepPath) {
  let names = [];
  try {
    names = fs.readdirSync(DOWNLOAD_DIR);
  } catch (_) {
    return;
  }
  for (const name of names) {
    if (!name.startsWith(`${id}_`)) continue;
    const full = path.join(DOWNLOAD_DIR, name);
    if (keepPath && full === keepPath) continue;
    try { fs.unlinkSync(full); } catch (_) {}
  }
}

function buildDownloadArgs(body, url, req, id, withProgress) {
  const opt = {
    videoQuality: pick(body.videoQuality, ENUMS.videoQuality, '1080'),
    audioFormat: pick(body.audioFormat, ENUMS.audioFormat, 'mp3'),
    audioBitrate: pick(body.audioBitrate, ENUMS.audioBitrate, '320'),
    downloadMode: pick(body.downloadMode, ENUMS.downloadMode, 'auto'),
    codec: pick(body.youtubeVideoCodec, ENUMS.youtubeVideoCodec, 'h264'),
    container: pick(body.container, ENUMS.container, 'mp4'),
    filenameStyle: pick(body.filenameStyle, ENUMS.filenameStyle, 'pretty'),
    subtitleLang: pick(body.subtitleLang, ENUMS.subtitleLang, 'none'),
    disableMetadata: body.disableMetadata === true,
    cookieSource: String(body.cookieSource || 'none')
  };

  const nameTpl = {
    pretty: '%(title).90B',
    classic: '%(extractor)s_%(id)s_%(title).60B',
    basic: '%(title).70B_%(height)sp',
    nerdy: '%(extractor)s_%(id)s_%(title).50B_%(height)sp_%(vcodec)s'
  }[opt.filenameStyle];

  const args = [
    ...baseYtDlpArgs(),
    '--windows-filenames',
    '--no-mtime',
    '-o', path.join(DOWNLOAD_DIR, `${id}_${nameTpl}.%(ext)s`),
    '--print', 'after_move:FINALPATH:%(filepath)s',
    ...cookieArgs(opt.cookieSource, isOwner(req))
  ];

  if (withProgress) {
    args.push(
      '--newline',
      '--progress',
      '--progress-template', 'download:PROG:%(progress._percent_str)s|%(progress._speed_str)s|%(progress._eta_str)s'
    );
  }

  if (!opt.disableMetadata) args.push('--add-metadata');
  if (opt.subtitleLang !== 'none') {
    args.push('--write-subs', '--write-auto-subs', '--sub-langs', opt.subtitleLang, '--embed-subs');
  }

  const codecFilter = { h264: '[vcodec^=avc1]', av1: '[vcodec^=av01]', vp9: '[vcodec^=vp9]' }[opt.codec];
  const q = opt.videoQuality === 'max' ? '' : `[height<=${opt.videoQuality}]`;

  if (opt.downloadMode === 'audio') {
    const audioMap = { mp3: 'mp3', best: 'm4a', wav: 'wav', ogg: 'vorbis', opus: 'opus' };
    args.push('-x', '--audio-format', audioMap[opt.audioFormat], '--audio-quality', `${opt.audioBitrate}K`);
  } else if (opt.downloadMode === 'gif') {
    args.push('-f', `bestvideo${q}[ext=mp4]/best${q}[ext=mp4]/best`, '--recode-video', 'gif');
  } else if (opt.downloadMode === 'mute') {
    args.push('-f', `bestvideo${q}${codecFilter}[ext=mp4]/bestvideo${q}[ext=mp4]/bestvideo${q}/best${q}`);
    args.push('--merge-output-format', opt.container);
  } else {
    args.push(
      '-f',
      `bestvideo${q}${codecFilter}[ext=mp4]+bestaudio[ext=m4a]/bestvideo${q}[ext=mp4]+bestaudio[ext=m4a]/bestvideo${q}+bestaudio/best${q}[ext=mp4]/best`
    );
    args.push('--merge-output-format', opt.container);
    if (opt.container === 'mp4') {
      args.push('--ppa', 'Merger+ffmpeg_o:-movflags +faststart');
    }
  }

  args.push('--', url);
  return args;
}

function runLocalDownload(body, url, req, { onEvent, signal } = {}) {
  return new Promise((resolve, reject) => {
    // 128-bit unguessable tunnel token (32 hex chars)
    const id = crypto.randomBytes(16).toString('hex');
    const args = buildDownloadArgs(body, url, req, id, Boolean(onEvent));

    if (signal?.aborted) {
      return reject(new HttpError(499, 'error.api.cancelled', '已取消下載'));
    }

    if (onEvent) onEvent({ type: 'stage', message: '🔍 正在解析媒體與取得最高畫質串流...' });

    const child = spawn(PYTHON_BIN, args, { windowsHide: true, env: SUBPROCESS_ENV });
    let finalPathFromStdout = '';
    let stderrTail = '';
    let settled = false;
    let lastEmit = 0;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      killProcessTree(child);
      removeJobFiles(id);
      reject(new HttpError(408, 'error.api.timeout', '處理逾時，影片可能過長或網路過慢'));
    }, JOB_TIMEOUT_MS);

    const onAbort = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      killProcessTree(child);
      setTimeout(() => removeJobFiles(id), 800);
      reject(new HttpError(499, 'error.api.cancelled', '已取消下載'));
    };

    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    const parseLine = (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      if (trimmed.startsWith('FINALPATH:')) {
        finalPathFromStdout = trimmed.slice('FINALPATH:'.length).trim();
        return;
      }
      if (onEvent && trimmed.startsWith('PROG:')) {
        const now = Date.now();
        if (now - lastEmit < 180) return;
        lastEmit = now;
        const [pctRaw = '', speedRaw = '', etaRaw = ''] = trimmed.slice(5).split('|');
        const pct = parseFloat(pctRaw.replace('%', '').trim());
        const speed = speedRaw.trim().replace(/^NA$/, '');
        const eta = etaRaw.trim().replace(/^NA$/, '');
        if (!Number.isNaN(pct)) {
          onEvent({ type: 'progress', percent: Math.min(100, Math.max(0, pct)), speed, eta });
        }
        return;
      }
      if (onEvent && /^\[(Merger|ExtractAudio|VideoConvertor|EmbedSubtitle|Metadata)\]/i.test(trimmed)) {
        onEvent({ type: 'stage', message: '🎬 正在用 FFmpeg 封裝影音與寫入資訊...' });
      }
    };

    let outBuf = '';
    child.stdout.on('data', (chunk) => {
      outBuf += chunk.toString('utf8');
      const parts = outBuf.split(/\r?\n|\r/);
      outBuf = parts.pop() || '';
      parts.forEach(parseLine);
    });

    child.stderr.on('data', (chunk) => {
      const text = chunk.toString('utf8');
      stderrTail = (stderrTail + text).slice(-4096);
      if (onEvent) {
        text.split(/\r?\n|\r/).forEach(parseLine);
      }
    });

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      removeJobFiles(id);
      reject(new HttpError(500, 'error.api.spawn', err.message || '無法啟動下載引擎'));
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
      if (outBuf) parseLine(outBuf);

      if (code !== 0) {
        removeJobFiles(id);
        const lines = stderrTail.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
        const errorLine = [...lines].reverse().find((l) => l.startsWith('ERROR')) || lines.pop() || '';
        const msg = errorLine.replace(/^ERROR:\s*/, '').slice(0, 300) || '無法下載此連結，請確認是否公開或需設定 Cookies';
        return reject(new HttpError(400, 'error.api.fetch.fail', msg));
      }

      let finalPath = finalPathFromStdout ? path.resolve(finalPathFromStdout) : '';
      if (!finalPath || !fs.existsSync(finalPath)) {
        const match = fs.readdirSync(DOWNLOAD_DIR).find((f) => f.startsWith(`${id}_`) && !/\.(part|ytdl|temp)$/i.test(f));
        finalPath = match ? path.join(DOWNLOAD_DIR, match) : '';
      }
      if (!finalPath || !fs.existsSync(finalPath) || !finalPath.startsWith(DOWNLOAD_DIR + path.sep)) {
        removeJobFiles(id);
        return reject(new HttpError(500, 'error.api.file_not_found', '轉檔完成但找不到輸出檔案'));
      }
      removeJobFiles(id, finalPath);

      const stat = fs.statSync(finalPath);
      const filename = path.basename(finalPath).slice(id.length + 1);
      const mimeType = MIME_TYPES[path.extname(finalPath).toLowerCase()] || 'application/octet-stream';
      tunnelStore.set(id, { filePath: finalPath, filename, mimeType, size: stat.size, createdAt: Date.now() });

      resolve({
        status: 'tunnel',
        id,
        url: `${publicBase(req)}/tunnel?id=${id}`,
        filename,
        size: stat.size,
        engine: 'yt-dlp'
      });
    });
  });
}

// ---------------------------------------------------------------------------
// Official cobalt-api engine
// ---------------------------------------------------------------------------
function toCobaltPayload(body, url) {
  const mode = pick(body.downloadMode, ENUMS.downloadMode, 'auto');
  return {
    url,
    videoQuality: pick(body.videoQuality, ENUMS.videoQuality, '1080'),
    audioFormat: pick(body.audioFormat, ENUMS.audioFormat, 'mp3'),
    audioBitrate: pick(body.audioBitrate, ENUMS.audioBitrate, '320'),
    filenameStyle: pick(body.filenameStyle, ENUMS.filenameStyle, 'pretty'),
    downloadMode: mode === 'gif' ? 'auto' : mode,
    youtubeVideoCodec: pick(body.youtubeVideoCodec, ENUMS.youtubeVideoCodec, 'h264'),
    disableMetadata: body.disableMetadata === true,
    convertGif: true
  };
}

async function forwardToUpstream(body, url, req) {
  const resp = await fetch(UPSTREAM, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify(toCobaltPayload(body, url)),
    signal: AbortSignal.timeout(120000)
  });
  let data;
  try {
    data = await resp.json();
  } catch (_) {
    data = { status: 'error', error: { code: 'error.upstream.invalid', message: '官方 Cobalt 引擎回應格式錯誤' } };
  }
  const base = publicBase(req);
  const rewrite = (u) => {
    try {
      const parsed = new URL(u);
      if (parsed.pathname === '/tunnel') return `${base}/upstream-tunnel${parsed.search}`;
    } catch (_) {}
    return u;
  };
  if (data && typeof data === 'object') {
    if (typeof data.url === 'string') data.url = rewrite(data.url);
    if (typeof data.audio === 'string') data.audio = rewrite(data.audio);
    if (Array.isArray(data.picker)) {
      data.picker.forEach((item) => {
        if (item && typeof item.url === 'string') item.url = rewrite(item.url);
      });
    }
    data.engine = 'cobalt-official';
  }
  return { statusCode: resp.status, body: data };
}

function isSuccess(result) {
  return result && result.statusCode === 200 && result.body && result.body.status !== 'error';
}

function safeDiagnosticCode(value, fallback = 'error.api.engine.failure') {
  return typeof value === 'string' && /^[A-Za-z0-9_.:-]{1,80}$/.test(value)
    ? value
    : fallback;
}

function safeDiagnosticMessage(value, fallback = 'Engine request failed') {
  if (typeof value !== 'string') return fallback;
  const message = value
    .replace(/https?:\/\/[^\s<>"']+/gi, '[redacted URL]')
    .replace(/\bBearer\s+[^\s,;]+/gi, 'Bearer [redacted]')
    .replace(/\b(?:authorization|proxy-authorization|cookie|set-cookie)\s*[:=]\s*[^,]*/gi, '[redacted header]')
    .replace(/\b(access[_-]?token|refresh[_-]?token|token|password|secret|api[_-]?key|signature|sig)\s*[:=]\s*[^&\s,;]+/gi, '$1=[redacted]')
    .replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ')
    .trim()
    .slice(0, 240);
  return message || fallback;
}

function diagnosticAttempt(engine, err) {
  const status = Number(err?.statusCode);
  return {
    engine,
    code: safeDiagnosticCode(err?.code),
    status_code: Number.isInteger(status) && status >= 100 && status <= 599 ? status : null,
    message: safeDiagnosticMessage(err?.message)
  };
}

class EngineDiagnosticError extends HttpError {
  constructor(err, attempts, requestId) {
    const primary = attempts[0];
    const status = primary?.status_code || Number(err?.statusCode);
    super(
      Number.isInteger(status) && status >= 100 && status <= 599 ? status : 500,
      primary?.code || safeDiagnosticCode(err?.code),
      primary?.message || safeDiagnosticMessage(err?.message)
    );
    this.requestId = requestId;
    this.attempts = attempts;
  }
}

function upstreamFailure(result) {
  const responseBody = result?.body && typeof result.body === 'object' ? result.body : {};
  const error = responseBody.error && typeof responseBody.error === 'object' ? responseBody.error : {};
  const responseStatus = Number(result?.statusCode);
  const statusCode = Number.isInteger(responseStatus) && responseStatus >= 100 && responseStatus <= 599
    ? (responseStatus === 200 ? 400 : responseStatus)
    : 502;
  return new HttpError(
    statusCode,
    safeDiagnosticCode(error.code, 'error.api.upstream'),
    safeDiagnosticMessage(error.message, 'Official Cobalt engine could not process this link')
  );
}

function shouldFallbackFromLocal(err, signal) {
  return !signal?.aborted && err?.statusCode !== 429 && err?.statusCode !== 499 &&
    err?.code !== 'error.api.busy' && err?.code !== 'error.api.cancelled' && err?.name !== 'AbortError';
}

async function coordinateEngineAttempts(engine, requestId, { runLocal, runOfficial, signal, onOfficialAttempt }) {
  const attempts = [];
  const attempt = async (engineName, operation, official = false) => {
    try {
      const result = await operation();
      if (official && !isSuccess(result)) {
        const err = upstreamFailure(result);
        attempts.push(diagnosticAttempt(engineName, err));
        return { error: err };
      }
      return { result: official ? result.body : result };
    } catch (err) {
      attempts.push(diagnosticAttempt(engineName, err));
      return { error: err };
    }
  };

  if (engine === 'cobalt-official') {
    if (onOfficialAttempt) onOfficialAttempt(false);
    const official = await attempt('cobalt-official', runOfficial, true);
    if (official.error) throw new EngineDiagnosticError(official.error, attempts, requestId);
    return official.result;
  }

  const local = await attempt('yt-dlp', runLocal);
  if (!local.error) return local.result;
  if (engine === 'auto' && UPSTREAM && shouldFallbackFromLocal(local.error, signal)) {
    if (onOfficialAttempt) onOfficialAttempt(true);
    const official = await attempt('cobalt-official', runOfficial, true);
    if (!official.error) return official.result;
  }
  throw new EngineDiagnosticError(local.error, attempts, requestId);
}

function engineErrorPayload(err) {
  return {
    status: 'error',
    error: {
      code: err.code,
      message: err.message,
      request_id: err.requestId,
      attempts: err.attempts
    }
  };
}

// ---------------------------------------------------------------------------
// File streaming (supports HTTP Range for iOS Safari / players)
// ---------------------------------------------------------------------------
function streamFile(req, res, filePath, extraHeaders) {
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch (_) {
    return sendText(res, 404, '找不到檔案');
  }
  const headers = { 'Accept-Ranges': 'bytes', ...extraHeaders };
  let start = 0;
  let end = stat.size - 1;
  let status = 200;
  const range = /^bytes=(\d*)-(\d*)$/.exec(String(req.headers.range || '').trim());
  if (range && (range[1] || range[2]) && stat.size > 0) {
    if (range[1] === '') {
      start = Math.max(0, stat.size - Number(range[2]));
    } else {
      start = Number(range[1]);
      if (range[2]) end = Math.min(Number(range[2]), stat.size - 1);
    }
    if (start > end || start >= stat.size) {
      res.writeHead(416, { 'Content-Range': `bytes */${stat.size}` });
      return res.end();
    }
    status = 206;
    headers['Content-Range'] = `bytes ${start}-${end}/${stat.size}`;
  }
  headers['Content-Length'] = stat.size === 0 ? 0 : end - start + 1;
  res.writeHead(status, headers);
  if (req.method === 'HEAD' || stat.size === 0) return res.end();
  const stream = fs.createReadStream(filePath, { start, end });
  stream.on('error', () => res.destroy());
  res.on('close', () => stream.destroy());
  stream.pipe(res);
}

async function proxyUpstreamTunnel(req, res, search) {
  if (!UPSTREAM) return sendText(res, 404, '未啟用官方 Cobalt 引擎');
  const target = new URL(`/tunnel${search}`, UPSTREAM);
  const controller = new AbortController();
  res.on('close', () => controller.abort());
  let upstreamResp;
  try {
    upstreamResp = await fetch(target, {
      headers: req.headers.range ? { range: String(req.headers.range) } : {},
      signal: controller.signal
    });
  } catch (_) {
    return sendText(res, 502, '上游 Cobalt 容器串流失敗');
  }
  const out = { 'Cache-Control': 'no-store' };
  for (const name of ['content-type', 'content-disposition', 'content-range', 'accept-ranges']) {
    const value = upstreamResp.headers.get(name);
    if (value) out[name] = value;
  }
  const length = upstreamResp.headers.get('content-length');
  if (length && !upstreamResp.headers.get('content-encoding')) out['content-length'] = length;
  res.writeHead(upstreamResp.status, out);
  if (!upstreamResp.body || req.method === 'HEAD') return res.end();
  const body = Readable.fromWeb(upstreamResp.body);
  body.on('error', () => res.destroy());
  body.pipe(res);
}

function serveStatic(req, res, pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname === '/' ? '/index.html' : pathname);
  } catch (_) {
    return sendText(res, 400, 'Bad Request');
  }
  if (decoded.includes('\0')) return sendText(res, 400, 'Bad Request');
  const filePath = path.resolve(PUBLIC_DIR, `.${path.posix.normalize(decoded.replace(/\\/g, '/'))}`);
  if (!filePath.startsWith(PUBLIC_DIR + path.sep)) return sendText(res, 403, 'Forbidden');
  let stat;
  try {
    stat = fs.statSync(filePath);
  } catch (_) {
    return sendText(res, 404, 'Not Found');
  }
  if (!stat.isFile()) return sendText(res, 404, 'Not Found');

  const ext = path.extname(filePath).toLowerCase();
  const headers = {
    'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    'Cache-Control': ext === '.html' || filePath.endsWith('sw.js') ? 'no-cache' : 'public, max-age=3600'
  };
  if (ext === '.html') {
    headers['Content-Security-Policy'] = [
      "default-src 'self'",
      "script-src 'self' 'unsafe-inline'",
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: https: http:",
      "connect-src 'self' https: http:",
      "frame-ancestors 'none'",
      "base-uri 'self'",
      "form-action 'self'"
    ].join('; ');
  }
  streamFile(req, res, filePath, headers);
}

// ---------------------------------------------------------------------------
// Request router
// ---------------------------------------------------------------------------
async function handle(req, res) {
  applyBaseHeaders(res);

  if (req.method === 'OPTIONS') {
    res.writeHead(204);
    return res.end();
  }

  const parsedUrl = new URL(req.url || '/', 'http://localhost');
  const { pathname } = parsedUrl;
  const isApi = pathname.startsWith('/api/') || (req.method === 'POST' && pathname === '/');

  if (ACCESS_TOKEN && (req.headers.authorization || req.headers['x-access-token'])) {
    checkAuthRateLimit(req);
    if (!tokenOk(req)) recordAuthFailure(req);
    else authFailures.delete(clientIp(req));
  }

  if (pathname === '/api/info' && req.method === 'GET') {
    const authorized = isAuthorized(req);
    const loopback = isLoopback(req);
    return sendJson(res, 200, {
      version: '10.x-dual-engine-secure',
      engines: { ytdlp: true, cobaltOfficial: Boolean(UPSTREAM) },
      authRequired: Boolean(ACCESS_TOKEN),
      authorized,
      owner: isOwner(req),
      canOpenFolder: IS_WIN && loopback,
      canUseBrowserCookies: IS_WIN && isOwner(req),
      hasCookiesFile: authorized ? Boolean(activeCookiesFile()) : undefined,
      lanIps: loopback ? getLanIps() : [],
      port: PORT,
      queue: authorized ? downloadLimiter.stats() : undefined
    });
  }

  if (isApi && !isAuthorized(req)) {
    return sendError(res, 401, 'error.api.auth.required', '需要存取密碼');
  }

  if (pathname === '/api/cookies') {
    if (!isOwner(req)) {
      return sendJson(res, 403, {
        ok: false,
        message: ACCESS_TOKEN
          ? '只有擁有者可以管理 Cookies'
          : '基於安全考量，請先在伺服器設定 ACCESS_TOKEN（存取密碼）後才能從其他裝置管理 Cookies'
      });
    }
    if (req.method === 'POST') {
      const body = await readJsonBody(req, 2 * 1024 * 1024);
      const text = typeof body.cookiesText === 'string' ? body.cookiesText.trim() : '';
      const looksValid = /^# (Netscape )?HTTP Cookie File/m.test(text) || /^[^\s#][^\t\r\n]*\t(TRUE|FALSE)\t/im.test(text);
      if (!text || !looksValid) {
        return sendJson(res, 400, { ok: false, message: '請貼上有效的 Netscape 格式 cookies.txt 內容' });
      }
      fs.writeFileSync(COOKIES_FILE, `${text}\n`, { encoding: 'utf8', mode: 0o600 });
      return sendJson(res, 200, { ok: true, message: '已成功儲存 cookies.txt 憑證（獨立加密目錄保護）！' });
    }
    if (req.method === 'DELETE') {
      for (const file of [COOKIES_FILE, ...LEGACY_COOKIE_FILES]) {
        try { if (fs.existsSync(file)) fs.unlinkSync(file); } catch (_) {}
      }
      return sendJson(res, 200, { ok: true, message: '已清除 cookies.txt 憑證' });
    }
    return sendText(res, 405, 'Method Not Allowed');
  }

  if (pathname === '/api/preview' && req.method === 'POST') {
    const body = await readJsonBody(req);
    const url = await validateMediaUrl(body.url);
    const owner = isOwner(req);
    const info = await previewLimiter.run(() => fetchMediaPreview(url, String(body.cookieSource || ''), owner));
    return sendJson(res, 200, info);
  }

  if (pathname === '/api/open-folder' && req.method === 'POST') {
    if (!IS_WIN || !isLoopback(req)) {
      return sendJson(res, 403, { ok: false, message: '只能在執行伺服器的 Windows 電腦上開啟資料夾' });
    }
    execFile('explorer.exe', [DOWNLOAD_DIR], { windowsHide: false }, () => {});
    return sendJson(res, 200, { ok: true });
  }

  // Delete a downloaded file from disk (from UI history list)
  if (pathname === '/api/tunnel' && req.method === 'DELETE') {
    const id = parsedUrl.searchParams.get('id') || '';
    const item = findTunnelItem(id);
    if (!item) return sendJson(res, 404, { ok: false, message: '紀錄已不存在' });
    tunnelStore.delete(id);
    try {
      if (fs.existsSync(item.filePath) && item.filePath.startsWith(DOWNLOAD_DIR + path.sep)) {
        fs.unlinkSync(item.filePath);
      }
    } catch (_) {}
    return sendJson(res, 200, { ok: true });
  }

  // Real-time NDJSON progress streaming endpoint for Web UI (supports true cancel!)
  if (req.method === 'POST' && pathname === '/api/cobalt-stream') {
    const body = await readJsonBody(req);
    const url = await validateMediaUrl(body.url);
    const engine = pick(body.engineMode, ENUMS.engineMode, 'auto');
    const requestId = crypto.randomBytes(16).toString('hex');

    const abortController = new AbortController();
    let responseFinished = false;
    res.on('close', () => {
      if (!responseFinished) abortController.abort();
    });

    res.writeHead(200, {
      'Content-Type': 'application/x-ndjson; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Accel-Buffering': 'no',
      'X-Request-ID': requestId
    });

    const sendLine = (obj) => {
      if (!res.writableEnded) res.write(`${JSON.stringify(obj)}\n`);
    };

    // Send keepalive ping every 15s so Synology Nginx Reverse Proxy (60s read timeout) never drops long 4K merges
    const keepaliveTimer = setInterval(() => sendLine({ type: 'ping' }), 15000);

    try {
      if (engine === 'cobalt-official' && !UPSTREAM) {
        throw new EngineDiagnosticError(
          new HttpError(400, 'error.api.engine.unavailable', '此伺服器未啟用官方 Cobalt 引擎'),
          [],
          requestId
        );
      }
      const result = await coordinateEngineAttempts(engine, requestId, {
        runLocal: () => {
          const stats = downloadLimiter.stats();
          if (stats.active >= MAX_JOBS) {
            sendLine({ type: 'stage', message: `⏳ 排隊等候中（前方尚有 ${stats.queued + 1} 個任務）...` });
          }
          return downloadLimiter.run(async () => {
            const threadsSpecial = await tryThreadsCarouselOrPhoto(url, body, req, {
              onEvent: sendLine,
              signal: abortController.signal
            });
            if (threadsSpecial) return threadsSpecial;
            const igSpecial = await tryInstagramMedia(url, body, req, {
              onEvent: sendLine,
              signal: abortController.signal
            });
            if (igSpecial) return igSpecial;
            const twitterSpecial = await tryTwitterMedia(url, body, req, {
              onEvent: sendLine,
              signal: abortController.signal
            });
            if (twitterSpecial) return twitterSpecial;
            return runLocalDownload(body, normalizeSocialUrlForFallback(url), req, {
              onEvent: sendLine,
              signal: abortController.signal
            });
          });
        },
        runOfficial: () => forwardToUpstream(body, normalizeSocialUrlForFallback(url), req),
        signal: abortController.signal,
        onOfficialAttempt: (isFallback) => sendLine({
          type: 'stage',
          message: isFallback
            ? '🔄 自動切換至官方 Cobalt 備援引擎重試...'
            : '🚀 正在透過官方 Cobalt 引擎解析...'
        })
      });
      sendLine({ type: 'done', result });
    } catch (err) {
      const diagnostic = err instanceof EngineDiagnosticError
        ? err
        : new EngineDiagnosticError(err, [], requestId);
      sendLine({
        type: 'error',
        code: diagnostic.code,
        message: diagnostic.message,
        request_id: requestId,
        attempts: diagnostic.attempts
      });
    } finally {
      clearInterval(keepaliveTimer);
      responseFinished = true;
      if (!res.writableEnded) res.end();
    }
    return;
  }

  // Standard Cobalt v10 JSON API (for iOS Shortcuts & standard clients)
  if (req.method === 'POST' && (pathname === '/api/cobalt' || pathname === '/')) {
    const body = await readJsonBody(req);
    const url = await validateMediaUrl(body.url);
    const engine = pick(body.engineMode, ENUMS.engineMode, 'auto');

    const requestId = crypto.randomBytes(16).toString('hex');
    if (engine === 'cobalt-official' && !UPSTREAM) {
      const unavailable = new EngineDiagnosticError(
        new HttpError(400, 'error.api.engine.unavailable', '此伺服器未啟用官方 Cobalt 引擎'),
        [],
        requestId
      );
      return sendJson(res, unavailable.statusCode, engineErrorPayload(unavailable));
    }

    try {
      const result = await coordinateEngineAttempts(engine, requestId, {
        runLocal: () => downloadLimiter.run(async () => {
          const threadsSpecial = await tryThreadsCarouselOrPhoto(url, body, req);
          if (threadsSpecial) return threadsSpecial;
          const igSpecial = await tryInstagramMedia(url, body, req);
          if (igSpecial) return igSpecial;
          const twitterSpecial = await tryTwitterMedia(url, body, req);
          if (twitterSpecial) return twitterSpecial;
          return runLocalDownload(body, normalizeSocialUrlForFallback(url), req);
        }),
        runOfficial: () => forwardToUpstream(body, normalizeSocialUrlForFallback(url), req)
      });
      return sendJson(res, 200, result);
    } catch (err) {
      if (err instanceof EngineDiagnosticError) {
        return sendJson(res, err.statusCode, engineErrorPayload(err));
      }
      throw err;
    }
  }

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/tunnel') {
    const id = parsedUrl.searchParams.get('id') || '';
    const item = findTunnelItem(id);
    if (!item) return sendText(res, 404, '找不到下載檔案或連結已過期');
    return streamFile(req, res, item.filePath, {
      'Content-Type': item.mimeType,
      'Content-Disposition': contentDisposition(item.filename),
      'Cache-Control': 'no-store'
    });
  }

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/upstream-tunnel') {
    return proxyUpstreamTunnel(req, res, parsedUrl.search);
  }

  if (req.method === 'GET' || req.method === 'HEAD') {
    return serveStatic(req, res, pathname);
  }

  return sendText(res, 405, 'Method Not Allowed');
}

// ---------------------------------------------------------------------------
function findTunnelItem(id) {
  if (!/^[a-f0-9]{32}$/.test(id)) return null;
  const cached = tunnelStore.get(id);
  if (cached && fs.existsSync(cached.filePath)) return cached;
  // Rehydrate from disk if container/server restarted while file is still within retention window
  try {
    const match = fs.readdirSync(DOWNLOAD_DIR).find(
      (f) => f.startsWith(`${id}_`) && !/\.(part|ytdl|temp)$/i.test(f)
    );
    if (match) {
      const filePath = path.join(DOWNLOAD_DIR, match);
      const stat = fs.statSync(filePath);
      if (stat.isFile()) {
        const filename = match.slice(id.length + 1);
        const mimeType = MIME_TYPES[path.extname(filePath).toLowerCase()] || 'application/octet-stream';
        const entry = { filePath, filename, mimeType, size: stat.size, createdAt: stat.mtimeMs };
        tunnelStore.set(id, entry);
        return entry;
      }
    }
  } catch (_) {}
  return null;
}

// Housekeeping
// ---------------------------------------------------------------------------
function sweep() {
  const now = Date.now();
  for (const [id, item] of tunnelStore) {
    if (now - item.createdAt > TUNNEL_TTL_MS) tunnelStore.delete(id);
  }
  for (const [ip, entry] of authFailures) {
    if (now > entry.resetAt) authFailures.delete(ip);
  }
  let entries = [];
  try {
    entries = fs.readdirSync(DOWNLOAD_DIR, { withFileTypes: true });
  } catch (_) {
    return;
  }
  for (const entry of entries) {
    if (!entry.isFile() || entry.name.startsWith('.')) continue;
    const full = path.join(DOWNLOAD_DIR, entry.name);
    let stat;
    try { stat = fs.statSync(full); } catch (_) { continue; }
    const age = now - stat.mtimeMs;
    const partial = /\.(part|ytdl|temp)$/i.test(entry.name) || /\.part-Frag\d+/i.test(entry.name);
    const expired = RETENTION_DAYS > 0 && age > RETENTION_DAYS * 86400000;
    if ((partial && age > JOB_TIMEOUT_MS * 2) || expired) {
      try { fs.unlinkSync(full); } catch (_) {}
    }
  }
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    if (err instanceof HttpError) return sendError(res, err.statusCode, err.code, err.message);
    console.error('[error]', err);
    if (res.headersSent) return res.destroy();
    return sendError(res, 500, 'error.api.internal', '伺服器內部錯誤');
  });
});

process.on('unhandledRejection', (err) => console.error('[unhandledRejection]', err));
process.on('uncaughtException', (err) => console.error('[uncaughtException]', err));

sweep();
setInterval(sweep, 30 * 60 * 1000).unref();

server.listen(PORT, HOST, () => {
  console.log('====================================================');
  console.log(' Cobalt 雙引擎安全強化版 (即時進度 + 手機 PWA) 已啟動');
  console.log(` 電腦本機開啟: http://localhost:${PORT}`);
  for (const ip of getLanIps()) console.log(` 手機同 Wi-Fi 開啟: http://${ip.address}:${PORT}`);
  console.log(` 下載檔案保存位置: ${DOWNLOAD_DIR}`);
  console.log(` 私密憑證保存位置: ${DATA_DIR}`);
  console.log(` 存取密碼: ${ACCESS_TOKEN ? '已啟用' : '未啟用（僅限信任內網）'}`);
  console.log('====================================================');
});
