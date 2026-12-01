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

function createHarness(t) {
  const scratch = process.env.TMPDIR || os.tmpdir();
  const root = fs.mkdtempSync(path.join(scratch, 'cobalt-engine-diagnostics-'));
  const env = {
    COBALT_UPSTREAM_URL: 'http://upstream.invalid/',
    DOWNLOAD_DIR: path.join(root, 'downloads'),
    DATA_DIR: path.join(root, 'data'),
    ALLOW_PRIVATE_URLS: '1',
    MAX_CONCURRENT_JOBS: '1',
    MAX_QUEUE: '0'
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
    console: { log() {}, error() {} },
    __dirname: root,
    process: { env, platform: process.platform, execPath: process.execPath }
  });
  const hooks = `
    globalThis.configureEngines = (local, official) => {
      if (local) runLocalDownload = local;
      if (official) forwardToUpstream = official;
    };
    globalThis.makeEngineError = (statusCode, code, message) => new HttpError(statusCode, code, message);
    globalThis.invokeRoute = (req, res) => handle(req, res).catch((err) => {
      if (err instanceof HttpError) return sendError(res, err.statusCode, err.code, err.message);
      return sendError(res, 500, 'error.api.internal', '伺服器內部錯誤');
    });
    globalThis.acquireQueueSlot = (fn) => downloadLimiter.run(fn);
  `;
  vm.runInContext(serverSource.slice(0, serverMarkerIndex) + hooks, context, { filename: 'server.js' });
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return context;
}

function makeRequest(endpoint, body) {
  const text = JSON.stringify({ url: 'http://127.0.0.1/media?sig=input-secret', ...body });
  const req = Readable.from([Buffer.from(text)]);
  req.method = 'POST';
  req.url = endpoint;
  req.headers = {
    host: 'localhost',
    'content-type': 'application/json',
    'content-length': String(Buffer.byteLength(text))
  };
  req.socket = { remoteAddress: '127.0.0.1' };
  return req;
}

async function callRoute(context, endpoint, body, options = {}) {
  const req = makeRequest(endpoint, body);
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
  if (typeof options.onResponse === 'function') options.onResponse(res);
  await context.invokeRoute(req, res);
  return { statusCode: res.statusCode, text: responseText };
}

test('auto JSON failure reports both engine outcomes and a server request ID', async (t) => {
  const context = createHarness(t);
  context.configureEngines(
    async () => { throw context.makeEngineError(400, 'error.api.fetch.fail', 'local parser failure'); },
    async () => ({
      statusCode: 429,
      body: { status: 'error', error: { code: 'error.upstream.rate_limit', message: 'upstream rate limited' } }
    })
  );

  const response = await callRoute(context, '/api/cobalt', { engineMode: 'auto' });
  assert.equal(response.statusCode, 400);
  const payload = JSON.parse(response.text);
  assert.equal(payload.status, 'error');
  assert.equal(payload.error.code, 'error.api.fetch.fail');
  assert.equal(payload.error.message, 'local parser failure');
  assert.match(payload.error.request_id, /^[a-f0-9]{32}$/);
  assert.deepEqual(payload.error.attempts, [
    { engine: 'yt-dlp', code: 'error.api.fetch.fail', status_code: 400, message: 'local parser failure' },
    { engine: 'cobalt-official', code: 'error.upstream.rate_limit', status_code: 429, message: 'upstream rate limited' }
  ]);
});

test('auto stream failure reports both engine outcomes and a server request ID', async (t) => {
  const context = createHarness(t);
  context.configureEngines(
    async () => { throw context.makeEngineError(400, 'error.api.fetch.fail', 'local parser failure'); },
    async () => ({
      statusCode: 503,
      body: { status: 'error', error: { code: 'error.upstream.unavailable', message: 'upstream unavailable' } }
    })
  );

  const response = await callRoute(context, '/api/cobalt-stream', { engineMode: 'auto' });
  assert.equal(response.statusCode, 200);
  const events = response.text.trim().split('\n').map((line) => JSON.parse(line));
  const errorEvent = events.find((event) => event.type === 'error');
  assert.equal(errorEvent.message, 'local parser failure');
  assert.match(errorEvent.request_id, /^[a-f0-9]{32}$/);
  assert.deepEqual(errorEvent.attempts, [
    { engine: 'yt-dlp', code: 'error.api.fetch.fail', status_code: 400, message: 'local parser failure' },
    { engine: 'cobalt-official', code: 'error.upstream.unavailable', status_code: 503, message: 'upstream unavailable' }
  ]);
});

test('fallback success leaves JSON and stream result data unchanged', async (t) => {
  const successBody = {
    status: 'tunnel',
    url: 'https://download.example/file.mp4',
    filename: 'file.mp4',
    engine: 'cobalt-official'
  };
  for (const endpoint of ['/api/cobalt', '/api/cobalt-stream']) {
    const context = createHarness(t);
    context.configureEngines(
      async () => { throw context.makeEngineError(400, 'error.api.fetch.fail', 'local parser failure'); },
      async () => ({ statusCode: 200, body: { ...successBody } })
    );
    const response = await callRoute(context, endpoint, { engineMode: 'auto' });
    if (endpoint === '/api/cobalt') {
      assert.equal(response.statusCode, 200);
      assert.deepEqual(JSON.parse(response.text), successBody);
    } else {
      const events = response.text.trim().split('\n').map((line) => JSON.parse(line));
      assert.deepEqual(events.find((event) => event.type === 'done').result, successBody);
    }
  }
});

test('single-engine failures report only the selected engine', async (t) => {
  {
    const context = createHarness(t);
    let officialCalls = 0;
    context.configureEngines(
      async () => { throw context.makeEngineError(400, 'error.api.fetch.fail', 'local failure'); },
      async () => {
        officialCalls += 1;
        return { statusCode: 503, body: { status: 'error', error: { code: 'error.upstream.unavailable', message: 'official failure' } } };
      }
    );
    const response = await callRoute(context, '/api/cobalt', { engineMode: 'yt-dlp' });
    const payload = JSON.parse(response.text);
    assert.equal(officialCalls, 0);
    assert.deepEqual(payload.error.attempts.map((attempt) => attempt.engine), ['yt-dlp']);
  }

  {
    const context = createHarness(t);
    let localCalls = 0;
    context.configureEngines(
      async () => {
        localCalls += 1;
        return { status: 'unexpected-local-success' };
      },
      async () => ({
        statusCode: 502,
        body: { status: 'error', error: { code: 'error.upstream.gateway', message: 'gateway failed' } }
      })
    );
    const response = await callRoute(context, '/api/cobalt', { engineMode: 'cobalt-official' });
    const payload = JSON.parse(response.text);
    assert.equal(response.statusCode, 502);
    assert.equal(localCalls, 0);
    assert.deepEqual(payload.error.attempts.map((attempt) => attempt.engine), ['cobalt-official']);
  }
});

test('JSON and stream routes do not fall back from a full local queue', async (t) => {
  const context = createHarness(t);
  let releaseQueue;
  let localCalls = 0;
  let officialCalls = 0;
  const held = context.acquireQueueSlot(() => new Promise((resolve) => { releaseQueue = resolve; }));
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(typeof releaseQueue, 'function');
  context.configureEngines(
    async () => {
      localCalls += 1;
      throw context.makeEngineError(400, 'error.api.fetch.fail', 'local should not start');
    },
    async () => {
      officialCalls += 1;
      return { statusCode: 503, body: { status: 'error', error: { code: 'error.upstream.unavailable', message: 'upstream failure' } } };
    }
  );

  try {
    for (const endpoint of ['/api/cobalt', '/api/cobalt-stream']) {
      const response = await callRoute(context, endpoint, { engineMode: 'auto' });
      const attempts = endpoint === '/api/cobalt'
        ? JSON.parse(response.text).error.attempts
        : response.text.trim().split('\n').map((line) => JSON.parse(line)).find((event) => event.type === 'error').attempts;
      assert.deepEqual(attempts.map(({ engine, code, status_code }) => ({ engine, code, status_code })), [
        { engine: 'yt-dlp', code: 'error.api.busy', status_code: 429 }
      ]);
    }
  } finally {
    releaseQueue();
    await held;
  }
  assert.equal(localCalls, 0);
  assert.equal(officialCalls, 0);
});

test('cancelled local work does not invoke the official fallback', async (t) => {
  {
    const context = createHarness(t);
    let officialCalls = 0;
    context.configureEngines(
      async () => { throw context.makeEngineError(499, 'error.api.cancelled', '已取消下載'); },
      async () => {
        officialCalls += 1;
        return { statusCode: 200, body: { status: 'unexpected-fallback' } };
      }
    );
    const response = await callRoute(context, '/api/cobalt', { engineMode: 'auto' });
    assert.equal(JSON.parse(response.text).error.attempts.length, 1);
    assert.equal(officialCalls, 0);
  }

  {
    const context = createHarness(t);
    let officialCalls = 0;
    let localStartedResolve;
    let response;
    const localStarted = new Promise((resolve) => { localStartedResolve = resolve; });
    context.configureEngines(
      async (_body, _url, _req, { signal }) => new Promise((_resolve, reject) => {
        localStartedResolve();
        signal.addEventListener('abort', () => {
          reject(context.makeEngineError(499, 'error.api.cancelled', '已取消下載'));
        }, { once: true });
      }),
      async () => {
        officialCalls += 1;
        return { statusCode: 200, body: { status: 'unexpected-fallback' } };
      }
    );
    const route = callRoute(context, '/api/cobalt-stream', { engineMode: 'auto' }, {
      onResponse: (res) => { response = res; }
    });
    await localStarted;
    response.emit('close');
    const result = await route;
    const errorEvent = result.text.trim().split('\n').map((line) => JSON.parse(line)).find((event) => event.type === 'error');
    assert.equal(errorEvent.attempts.length, 1);
    assert.equal(officialCalls, 0);
  }
});

test('engine diagnostics redact signed URLs, tokens, and cookie or auth values', async (t) => {
  const context = createHarness(t);
  context.configureEngines(
    async () => {
      throw context.makeEngineError(
        400,
        'error.api.fetch.fail',
        'request failed https://cdn.invalid/file?X-Amz-Signature=LOCAL_SIG&token=LOCAL_TOKEN'
      );
    },
    async () => {
      throw new Error('upstream failed: token=UPSTREAM_TOKEN, Authorization: Bearer UPSTREAM_BEARER, Cookie: session=UPSTREAM_COOKIE; Path=/');
    }
  );

  const response = await callRoute(context, '/api/cobalt', { engineMode: 'auto' });
  const payload = JSON.parse(response.text);
  const serialized = JSON.stringify(payload);
  for (const secret of [
    'LOCAL_SIG', 'LOCAL_TOKEN', 'UPSTREAM_TOKEN', 'UPSTREAM_BEARER', 'UPSTREAM_COOKIE',
    'cdn.invalid', 'X-Amz-Signature'
  ]) {
    assert.equal(serialized.includes(secret), false, `diagnostics leaked ${secret}`);
  }
  assert.equal(payload.error.attempts[0].message, 'request failed [redacted URL]');
  assert.match(payload.error.attempts[1].message, /token=\[redacted\]/i);
  assert.equal(payload.error.attempts[1].status_code, null);
  assert.ok(payload.error.attempts.every((attempt) => attempt.message.length <= 240));
});
