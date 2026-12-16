'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const zlib = require('node:zlib');
const { EventEmitter } = require('node:events');
const { Readable } = require('node:stream');
const { test } = require('node:test');

const serverSource = fs.readFileSync(path.resolve(__dirname, '../server.js'), 'utf8');
const serverMarker = 'const server = http.createServer';
const serverMarkerIndex = serverSource.indexOf(serverMarker);
assert(serverMarkerIndex > 0, 'server source marker must be present');

function mockJsonResponse(status, data, headers = {}) {
  const lower = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (name) => lower[String(name).toLowerCase()] ?? null },
    json: async () => data,
    text: async () => (typeof data === 'string' ? data : JSON.stringify(data))
  };
}

function mockBinaryResponse(bytes) {
  const buf = Buffer.from(bytes);
  return {
    ok: true,
    status: 200,
    headers: { get: (name) => (String(name).toLowerCase() === 'content-length' ? String(buf.length) : null) },
    body: Readable.toWeb(Readable.from([buf]))
  };
}

function encryptCookieCloudLegacy(uuid, password, payloadObj) {
  const keyStr = crypto.createHash('md5').update(`${uuid}-${password}`, 'utf8').digest('hex').slice(0, 16);
  const salt = crypto.randomBytes(8);
  const passBuf = Buffer.from(keyStr, 'utf8');
  let derived = Buffer.alloc(0);
  let prev = Buffer.alloc(0);
  while (derived.length < 48) {
    prev = crypto.createHash('md5').update(Buffer.concat([prev, passBuf, salt])).digest();
    derived = Buffer.concat([derived, prev]);
  }
  const cipher = crypto.createCipheriv('aes-256-cbc', derived.subarray(0, 32), derived.subarray(32, 48));
  const encrypted = Buffer.concat([
    Buffer.from('Salted__', 'latin1'),
    salt,
    cipher.update(JSON.stringify(payloadObj), 'utf8'),
    cipher.final()
  ]);
  return encrypted.toString('base64');
}

function encryptCookieCloudFixed(uuid, password, payloadObj) {
  const keyStr = crypto.createHash('md5').update(`${uuid}-${password}`, 'utf8').digest('hex').slice(0, 16);
  const cipher = crypto.createCipheriv('aes-128-cbc', Buffer.from(keyStr, 'utf8'), Buffer.alloc(16, 0));
  return Buffer.concat([cipher.update(JSON.stringify(payloadObj), 'utf8'), cipher.final()]).toString('base64');
}

function createHarness(t, fetchImpl, extraEnv = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cobalt-all-platforms-'));
  const env = {
    COBALT_UPSTREAM_URL: 'http://upstream.invalid/',
    POT_PROVIDER_URL: 'http://bgutil-pot:4416',
    DOWNLOAD_DIR: path.join(root, 'downloads'),
    DATA_DIR: path.join(root, 'data'),
    ALLOW_PRIVATE_URLS: '1',
    ...extraEnv
  };
  const context = vm.createContext({
    require,
    Buffer,
    URL,
    AbortController,
    AbortSignal,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    fetch: fetchImpl || (async () => mockJsonResponse(404, {})),
    console: { log() {}, error() {} },
    __dirname: root,
    process: { env, platform: process.platform, execPath: process.execPath }
  });
  const hooks = `
    globalThis.invokeRoute = (req, res) => handle(req, res).catch((err) => {
      if (err instanceof HttpError) return sendError(res, err.statusCode, err.code, err.message);
      return sendError(res, 500, 'error.api.internal', '伺服器內部錯誤');
    });
    globalThis.baseYtDlpArgs = baseYtDlpArgs;
    globalThis.readCookiesForDomains = readCookiesForDomains;
  `;
  vm.runInContext(serverSource.slice(0, serverMarkerIndex) + hooks, context, { filename: 'server.js' });
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return { context, root };
}

async function sendHttp(context, { method = 'POST', url = '/api/cobalt', body = null, gzip = false, headers = {} }) {
  let buf = Buffer.alloc(0);
  if (body !== null) {
    const raw = Buffer.isBuffer(body) ? body : Buffer.from(JSON.stringify(body), 'utf8');
    buf = gzip ? zlib.gzipSync(raw) : raw;
  }
  const req = Readable.from(buf.length ? [buf] : []);
  req.method = method;
  req.url = url;
  req.headers = {
    host: 'localhost:3000',
    ...(body !== null ? { 'content-type': 'application/json', 'content-length': String(buf.length) } : {}),
    ...(gzip ? { 'content-encoding': 'gzip' } : {}),
    ...headers
  };
  req.socket = { remoteAddress: '127.0.0.1' };

  const res = new EventEmitter();
  let responseText = '';
  res.headersSent = false;
  res.writableEnded = false;
  res.setHeader = () => {};
  res.writeHead = (statusCode) => {
    res.statusCode = statusCode;
    res.headersSent = true;
  };
  res.write = (chunk) => { responseText += chunk; return true; };
  res.end = (chunk = '') => {
    responseText += chunk;
    res.writableEnded = true;
    return res;
  };
  await context.invokeRoute(req, res);
  return { statusCode: res.statusCode, text: responseText };
}

test('CookieCloud built-in receiver supports legacy Salted__ + gzip, aes-128-cbc-fixed, and UUID binding', async (t) => {
  const { context, root } = createHarness(t);

  // 1. Owner enables CookieCloud with E2E password
  const cfgRes = await sendHttp(context, {
    method: 'POST',
    url: '/api/cookiecloud',
    body: { password: 'my-secret-e2e-password' }
  });
  assert.equal(cfgRes.statusCode, 200);

  // 2. Wrong password must be rejected with 403
  const badCipher = encryptCookieCloudLegacy('user_uuid_01', 'wrong-password', {
    cookie_data: { 'instagram.com': [{ domain: '.instagram.com', name: 'sessionid', value: 'BAD' }] }
  });
  const badPush = await sendHttp(context, {
    method: 'POST',
    url: '/cookiecloud/update',
    body: { uuid: 'user_uuid_01', encrypted: badCipher, crypto_type: 'legacy' }
  });
  assert.equal(badPush.statusCode, 403);

  // 3. Valid legacy gzipped push auto-binds UUID and writes data/cookies.txt with #HttpOnly_
  const samplePayload = {
    cookie_data: {
      'instagram.com': [
        { domain: '.instagram.com', path: '/', secure: true, httpOnly: true, expirationDate: 4102444800, name: 'sessionid', value: 'IG_LIVE_SESSION' },
        { domain: '.instagram.com', path: '/', secure: true, httpOnly: false, expirationDate: 4102444800, name: 'csrftoken', value: 'IG_CSRF' }
      ]
    }
  };
  const goodLegacy = encryptCookieCloudLegacy('user_uuid_01', 'my-secret-e2e-password', samplePayload);
  const pushRes = await sendHttp(context, {
    method: 'POST',
    url: '/cookiecloud/update',
    gzip: true,
    body: { uuid: 'user_uuid_01', encrypted: goodLegacy, crypto_type: 'legacy' }
  });
  assert.equal(pushRes.statusCode, 200);
  assert.deepEqual(JSON.parse(pushRes.text), { action: 'done' });

  const cookiesTxt = fs.readFileSync(path.join(root, 'data', 'cookies.txt'), 'utf8');
  assert.match(cookiesTxt, /#HttpOnly_\.instagram\.com\tTRUE\t\/\tTRUE\t4102444800\tsessionid\tIG_LIVE_SESSION/);
  assert.equal(context.readCookiesForDomains(['instagram.com']).map.sessionid, 'IG_LIVE_SESSION');

  // 4. Different UUID is rejected once bound
  const otherUuidCipher = encryptCookieCloudFixed('attacker_uuid', 'my-secret-e2e-password', samplePayload);
  const mismatchRes = await sendHttp(context, {
    method: 'POST',
    url: '/cookiecloud/update',
    body: { uuid: 'attacker_uuid', encrypted: otherUuidCipher, crypto_type: 'aes-128-cbc-fixed' }
  });
  assert.equal(mismatchRes.statusCode, 403);

  // 5. Same bound UUID using aes-128-cbc-fixed updates cookies cleanly
  const updatedPayload = {
    cookie_data: {
      'xiaohongshu.com': [
        { domain: '.xiaohongshu.com', path: '/', secure: true, httpOnly: true, expirationDate: 4102444800, name: 'web_session', value: 'XHS_FRESH_TOKEN' }
      ]
    }
  };
  const fixedCipher = encryptCookieCloudFixed('user_uuid_01', 'my-secret-e2e-password', updatedPayload);
  const fixedRes = await sendHttp(context, {
    method: 'POST',
    url: '/update',
    body: { uuid: 'user_uuid_01', encrypted: fixedCipher, crypto_type: 'aes-128-cbc-fixed' }
  });
  assert.equal(fixedRes.statusCode, 200);
  assert.equal(context.readCookiesForDomains(['xiaohongshu.com']).map.web_session, 'XHS_FRESH_TOKEN');

  // 6. GET /cookiecloud/get/:uuid returns encrypted payload for bound UUID only
  const getOk = await sendHttp(context, { method: 'GET', url: '/cookiecloud/get/user_uuid_01' });
  assert.equal(getOk.statusCode, 200);
  assert.equal(JSON.parse(getOk.text).crypto_type, 'aes-128-cbc-fixed');
  const get404 = await sendHttp(context, { method: 'GET', url: '/cookiecloud/get/other_uuid' });
  assert.equal(get404.statusCode, 404);
});

test('baseYtDlpArgs wires POT_PROVIDER_URL and generic:impersonate', (t) => {
  const { context } = createHarness(t);
  const args = context.baseYtDlpArgs();
  assert.ok(args.includes('generic:impersonate'));
  assert.ok(args.includes('youtubepot-bgutilhttp:base_url=http://bgutil-pot:4416'));
});

test('Bluesky, TikTok Photo Mode, and Xiaohongshu watermark-free engines extract original media', async (t) => {
  const { context } = createHarness(t, async (url) => {
    const u = String(url);
    // Bluesky
    if (u.includes('resolveHandle')) {
      return mockJsonResponse(200, { did: 'did:plc:creator123' });
    }
    if (u.includes('getPostThread')) {
      return mockJsonResponse(200, {
        thread: {
          post: {
            author: { did: 'did:plc:creator123', handle: 'artist.bsky.social', displayName: 'Artist' },
            record: {
              text: 'Original uncompressed animation',
              embed: { $type: 'app.bsky.embed.video', video: { ref: { $link: 'bafkreivideocid' } } }
            },
            embed: { $type: 'app.bsky.embed.video#view', thumbnail: 'https://video.bsky.app/thumb.jpg' }
          }
        }
      });
    }
    if (u.includes('plc.directory')) {
      return mockJsonResponse(200, { service: [{ id: '#atproto_pds', serviceEndpoint: 'https://pds.bsky.network' }] });
    }
    if (u.includes('com.atproto.sync.getBlob')) {
      return mockBinaryResponse('BSKY_ORIGINAL_MP4_BLOB');
    }

    // TikTok Photo Mode
    if (u.includes('tikwm.com/api/')) {
      return mockJsonResponse(200, {
        code: 0,
        data: {
          id: '777',
          title: 'TikTok Photo Carousel',
          author: { unique_id: 'creator_tt' },
          music: 'https://sf16.tiktokcdn.com/music.mp3',
          images: ['https://p16.tiktokcdn.com/slide1.jpg', 'https://p16.tiktokcdn.com/slide2.jpg']
        }
      });
    }

    // Xiaohongshu shortlink + SSR __INITIAL_STATE__ with JS undefined
    if (u.startsWith('https://xhslink.com/')) {
      return mockJsonResponse(302, '', { location: 'https://www.xiaohongshu.com/explore/66aabbcc?xsec_token=tok123' });
    }
    if (u.includes('xiaohongshu.com/explore/')) {
      const html = `<html><script>window.__INITIAL_STATE__={"note":{"noteDetailMap":{"66aabbcc":{"currentTime":undefined,"note":{"noteId":"66aabbcc","type":"video","title":"無浮水印測試","user":{"nickname":"小紅書作者"},"video":{"consumer":{"originVideoKey":"spectrum/raw_1080p.mp4"}}}}}}}</script></html>`;
      return mockJsonResponse(200, html);
    }

    return mockBinaryResponse('DOWNLOADED_MEDIA_BYTES');
  });

  // 1. Bluesky original PDS blob MP4
  const bskyRes = await sendHttp(context, { body: { url: 'https://bsky.app/profile/artist.bsky.social/post/3labcd' } });
  assert.equal(bskyRes.statusCode, 200);
  const bskyBody = JSON.parse(bskyRes.text);
  assert.equal(bskyBody.engine, 'bsky-native');
  assert.equal(bskyBody.size, 22);

  // 2. TikTok Photo Mode carousel -> picker
  const ttRes = await sendHttp(context, { body: { url: 'https://www.tiktok.com/@creator_tt/photo/777' } });
  assert.equal(ttRes.statusCode, 200);
  const ttBody = JSON.parse(ttRes.text);
  assert.equal(ttBody.status, 'picker');
  assert.equal(ttBody.engine, 'tiktok-nowm');
  assert.equal(ttBody.picker.length, 2);

  // 3. Xiaohongshu shortlink -> watermark-free originVideoKey MP4
  const xhsRes = await sendHttp(context, { body: { url: 'https://xhslink.com/a/xyz123' } });
  assert.equal(xhsRes.statusCode, 200);
  const xhsBody = JSON.parse(xhsRes.text);
  assert.equal(xhsBody.status, 'tunnel');
  assert.equal(xhsBody.engine, 'xhs-native');
  assert.match(xhsBody.filename, /無浮水印測試/);
});
