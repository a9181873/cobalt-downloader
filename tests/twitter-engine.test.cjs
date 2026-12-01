'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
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
    json: async () => data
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

function createHarness(t, fetchImpl, extraEnv = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cobalt-twitter-test-'));
  const env = {
    COBALT_UPSTREAM_URL: 'http://upstream.invalid/',
    DOWNLOAD_DIR: path.join(root, 'downloads'),
    DATA_DIR: path.join(root, 'data'),
    ALLOW_PRIVATE_URLS: '1',
    MAX_CONCURRENT_JOBS: '2',
    MAX_QUEUE: '2',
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
    fetch: fetchImpl,
    console: { log() {}, error() {} },
    __dirname: root,
    process: { env, platform: process.platform, execPath: process.execPath }
  });
  const hooks = `
    globalThis.configureFallbackEngines = (local, official) => {
      if (local) runLocalDownload = local;
      if (official) forwardToUpstream = official;
    };
    globalThis.invokeRoute = (req, res) => handle(req, res).catch((err) => {
      if (err instanceof HttpError) return sendError(res, err.statusCode, err.code, err.message);
      return sendError(res, 500, 'error.api.internal', '伺服器內部錯誤');
    });
    globalThis.pickBestTwitterVideoUrl = pickBestTwitterVideoUrl;
    globalThis.toOrigTwimgPhoto = toOrigTwimgPhoto;
    globalThis.normalizeTwitterUrlForFallback = normalizeTwitterUrlForFallback;
    globalThis.threadsShortcodeToPk = threadsShortcodeToPk;
    globalThis.readCookiesForDomains = readCookiesForDomains;
  `;
  vm.runInContext(serverSource.slice(0, serverMarkerIndex) + hooks, context, { filename: 'server.js' });
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return { context, root };
}

async function callRoute(context, endpoint, body) {
  const text = JSON.stringify(body);
  const req = Readable.from([Buffer.from(text)]);
  req.method = 'POST';
  req.url = endpoint;
  req.headers = {
    host: 'localhost:3000',
    'content-type': 'application/json',
    'content-length': String(Buffer.byteLength(text))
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

test('pickBestTwitterVideoUrl honors landscape and vertical 9:16 videoQuality caps', (t) => {
  const { context } = createHarness(t, async () => mockJsonResponse(404, {}));
  const variants = [
    { content_type: 'application/x-mpegURL', url: 'https://video.twimg.com/ext_tw_video/1/pl/master.m3u8' },
    { content_type: 'video/mp4', bitrate: 832000, url: 'https://video.twimg.com/ext_tw_video/1/pu/vid/360x640/low.mp4' },
    { content_type: 'video/mp4', bitrate: 2176000, url: 'https://video.twimg.com/ext_tw_video/1/pu/vid/720x1280/hd.mp4' },
    { content_type: 'video/mp4', bitrate: 10368000, url: 'https://video.twimg.com/ext_tw_video/1/pu/vid/1080x1920/fhd.mp4' }
  ];

  assert.match(context.pickBestTwitterVideoUrl(variants, '', 'max'), /1080x1920\/fhd\.mp4$/);
  assert.match(context.pickBestTwitterVideoUrl(variants, '', '1080'), /1080x1920\/fhd\.mp4$/);
  assert.match(context.pickBestTwitterVideoUrl(variants, '', '720'), /720x1280\/hd\.mp4$/);
  assert.match(context.pickBestTwitterVideoUrl(variants, '', '480'), /360x640\/low\.mp4$/);
  assert.equal(
    context.toOrigTwimgPhoto('https://pbs.twimg.com/media/FXazugRWIAQZmml?format=jpg&name=large'),
    'https://pbs.twimg.com/media/FXazugRWIAQZmml?format=jpg&name=orig'
  );
  assert.equal(
    context.normalizeTwitterUrlForFallback('https://fixupx.com/SpaceX/status/1798701489097183286'),
    'https://x.com/SpaceX/status/1798701489097183286'
  );
});

test('3-layer X waterfall falls back from FxTwitter failure to VxTwitter and Syndication', async (t) => {
  const seenUrls = [];
  const { context } = createHarness(t, async (url) => {
    seenUrls.push(String(url));
    if (String(url).startsWith('https://t.co/')) {
      return mockJsonResponse(301, {}, { location: 'https://x.com/SpaceX/status/1798701489097183286' });
    }
    if (String(url).includes('api.fxtwitter.com')) {
      return mockJsonResponse(503, { code: 503 });
    }
    if (String(url).includes('api.vxtwitter.com')) {
      return mockJsonResponse(502, {});
    }
    if (String(url).includes('cdn.syndication.twimg.com')) {
      return mockJsonResponse(200, {
        __typename: 'Tweet',
        text: 'Starship splashdown https://t.co/abc',
        user: { screen_name: 'SpaceX', name: 'SpaceX' },
        mediaDetails: [
          {
            type: 'video',
            media_url_https: 'https://pbs.twimg.com/thumb.jpg',
            video_info: {
              duration_millis: 15000,
              variants: [
                { content_type: 'video/mp4', bitrate: 5000000, url: 'https://video.twimg.com/vid/1920x1080/clip.mp4' }
              ]
            }
          }
        ]
      });
    }
    if (String(url).includes('video.twimg.com')) {
      return mockBinaryResponse('MP4_VIDEO_BYTES');
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  });

  const resp = await callRoute(context, '/api/cobalt', { url: 'https://t.co/AbCdEf123', engineMode: 'auto' });
  assert.equal(resp.statusCode, 200);
  const body = JSON.parse(resp.text);
  assert.equal(body.status, 'tunnel');
  assert.equal(body.engine, 'x-native');
  assert.equal(body.filename, 'Starship splashdown (@SpaceX).mp4');
  assert.equal(body.size, 15);
  assert.ok(seenUrls.some((u) => u.includes('api.fxtwitter.com')));
  assert.ok(seenUrls.some((u) => u.includes('api.vxtwitter.com')));
  assert.ok(seenUrls.some((u) => u.includes('cdn.syndication.twimg.com')));
});

test('multi-photo/video X posts return picker with upgraded orig photos and quote tweet support', async (t) => {
  const mediaFetches = [];
  const { context } = createHarness(t, async (url) => {
    const u = String(url);
    if (u.includes('api.fxtwitter.com')) {
      return mockJsonResponse(200, {
        code: 200,
        tweet: {
          text: 'Check out this quoted gallery!',
          author: { screen_name: 'quoter', name: 'Quoter' },
          media: { all: [] },
          quote: {
            media: {
              all: [
                { type: 'photo', url: 'https://pbs.twimg.com/media/PhotoOne.jpg?name=large' },
                {
                  type: 'video',
                  url: 'https://video.twimg.com/ext_tw_video/2/pu/vid/1280x720/two.mp4',
                  thumbnail_url: 'https://pbs.twimg.com/media/ThumbTwo.jpg',
                  variants: [{ content_type: 'video/mp4', bitrate: 2000000, url: 'https://video.twimg.com/ext_tw_video/2/pu/vid/1280x720/two.mp4' }]
                }
              ]
            }
          }
        }
      });
    }
    mediaFetches.push(u);
    return mockBinaryResponse('MEDIA_PAYLOAD');
  });

  const resp = await callRoute(context, '/api/cobalt', {
    url: 'https://fxtwitter.com/quoter/status/987654321012345678',
    engineMode: 'auto'
  });
  assert.equal(resp.statusCode, 200);
  const body = JSON.parse(resp.text);
  assert.equal(body.status, 'picker');
  assert.equal(body.engine, 'x-native');
  assert.equal(body.picker.length, 2);
  assert.equal(body.picker[0].type, '圖片');
  assert.equal(body.picker[1].type, '影片');
  assert.equal(mediaFetches[0], 'https://pbs.twimg.com/media/PhotoOne.jpg?name=orig');
});

test('private or text-only X tweets fall through cleanly to yt-dlp with normalized x.com URL', async (t) => {
  let localUrlSeen = '';
  const { context } = createHarness(t, async () => mockJsonResponse(404, { code: 404 }));
  context.configureFallbackEngines(async (_body, url) => {
    localUrlSeen = url;
    return { status: 'tunnel', url: 'http://localhost:3000/tunnel?id=abc', filename: 'fallback.mp4', engine: 'yt-dlp' };
  });

  const resp = await callRoute(context, '/api/cobalt', {
    url: 'https://vxtwitter.com/locked_user/status/112233445566778899',
    engineMode: 'yt-dlp'
  });
  assert.equal(resp.statusCode, 200);
  assert.equal(localUrlSeen, 'https://x.com/locked_user/status/112233445566778899');
});

test('Meta 39-char private shortcode PK truncation and #HttpOnly_ cookies.txt parsing unlock IG & Threads', async (t) => {
  let sawIgSessionCookie = false;
  const { context, root } = createHarness(t, async (url, init = {}) => {
    const u = String(url);
    if (u.includes('/api/v1/media/')) {
      sawIgSessionCookie = String(init.headers?.Cookie || '').includes('sessionid=SECRET_IG_SESSION');
      return mockJsonResponse(200, {
        items: [
          {
            code: 'Chunk8-jurw',
            user: { username: 'private_creator', full_name: 'Private Creator' },
            caption: { text: 'Members only clip' },
            video_versions: [
              { type: 101, width: 1080, height: 1920, url: 'https://scontent.cdninstagram.com/v/reel_1080.mp4' }
            ],
            image_versions2: { candidates: [{ width: 1080, height: 1920, url: 'https://scontent.cdninstagram.com/v/thumb.jpg' }] }
          }
        ]
      });
    }
    if (u.includes('cdninstagram.com')) {
      return mockBinaryResponse('IG_PRIVATE_REEL_MP4');
    }
    throw new Error(`Unexpected URL: ${u}`);
  });

  // 11-char shortcode and 39-char private shortcode must yield identical 64-bit PK!
  assert.equal(
    context.threadsShortcodeToPk('Chunk8-jurw'),
    context.threadsShortcodeToPk('Chunk8-jurw_ABCDEFGHIJKLMNOPQRSTUVWXYZ12')
  );

  fs.writeFileSync(
    path.join(root, 'data', 'cookies.txt'),
    [
      '# Netscape HTTP Cookie File',
      '#HttpOnly_.instagram.com\tTRUE\t/\tTRUE\t4102444800\tsessionid\tSECRET_IG_SESSION',
      '.instagram.com\tTRUE\t/\tTRUE\t4102444800\tcsrftoken\tCSRF_TOKEN_123'
    ].join('\n'),
    'utf8'
  );

  const parsedCookies = context.readCookiesForDomains(['threads.com', 'instagram.com']);
  assert.equal(parsedCookies.hasSession, true);
  assert.equal(parsedCookies.map.sessionid, 'SECRET_IG_SESSION');

  const resp = await callRoute(context, '/api/cobalt', {
    url: 'https://www.instagram.com/reel/Chunk8-jurw_ABCDEFGHIJKLMNOPQRSTUVWXYZ12/',
    engineMode: 'yt-dlp'
  });
  assert.equal(resp.statusCode, 200);
  const body = JSON.parse(resp.text);
  assert.equal(body.status, 'tunnel');
  assert.equal(body.engine, 'ig-native');
  assert.equal(sawIgSessionCookie, true);
});

test('Age-gated (18+) Instagram post without cookies returns clear cookies.txt unlock instructions', async (t) => {
  const { context } = createHarness(t, async (url) => {
    const u = String(url);
    if (u.includes('get_ruling_for_content')) {
      return mockJsonResponse(200, {
        status: 'fail',
        title: 'Restricted Video',
        description: 'You must be 18 years old or over to see this video'
      });
    }
    if (u.includes('/api/graphql')) {
      return mockJsonResponse(200, { data: { xig_polaris_media: { if_not_gated_logged_out: null } } });
    }
    return mockJsonResponse(200, '');
  });

  const resp = await callRoute(context, '/api/cobalt', {
    url: 'https://www.instagram.com/reel/Chunk8-jurw/',
    engineMode: 'yt-dlp'
  });
  assert.equal(resp.statusCode, 400);
  const body = JSON.parse(resp.text);
  assert.equal(body.error.code, 'error.api.instagram.auth_required');
  assert.match(body.error.message, /cookies\.txt/);
});

